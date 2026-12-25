"""Team Cymru IP-to-ASN DNS sorgusu.

Kaynak ve kullanım koşulları (kontrol: team-cymru.com/ip-asn-mapping):
- Ücretsiz topluluk hizmeti; yoğun kullanım için DNS arayüzü önerilir.
- Aynı /24 (IPv4) veya /64 (IPv6) içindeki adresler tekil sorgulanmaz: önbellek anahtarı bu ağdır.
- Veri 4 saatte bir yenilenir; TTL'lere uyulur.
- Aynı prefix için birden fazla origin ASN normaldir (multihoming).
- Ülke kodu REGISTRY verisidir, IP geolocation olarak kullanılamaz.
- Bogon adresler için sızmış rotalar dönebilir; bu yüzden global olmayan adresler sorgulanmaz.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from modules.infrastructure.models import AsnInfo

from .errors import DnsError, DnsNoData, DnsNotFound, DnsTemporaryFailure, DnsTimeout
from .resilience import MinIntervalLimiter, TtlCache, retry_call
from .transport import DnsTransport

ORIGIN4_ZONE = "origin.asn.cymru.com"
ORIGIN6_ZONE = "origin6.asn.cymru.com"
ASN_ZONE = "asn.cymru.com"
MAX_TTL = 4 * 3600          # kaynak verisi 4 saatte bir yenilenir
NEGATIVE_TTL = 300          # "bulunamadı" sonuçları kısa süre önbelleğe alınır


class CymruParseError(ValueError):
    pass


@dataclass(frozen=True)
class OriginRecord:
    origin_asns: list[int]
    prefix: str
    country_code: str | None
    registry: str | None
    allocated: str | None
    raw: str = ""            # kanıt için ham TXT satırı (kırpılmış)


@dataclass(frozen=True)
class AsDescription:
    asn: int
    country_code: str | None
    registry: str | None
    allocated: str | None
    as_name: str | None
    org_name: str | None
    raw: str = ""


def origin_query_name(ip) -> str:
    if ip.version == 4:
        return ".".join(reversed(str(ip).split("."))) + "." + ORIGIN4_ZONE
    return ".".join(reversed(ip.exploded.replace(":", ""))) + "." + ORIGIN6_ZONE


def aggregate_network(ip):
    return ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False)


def _fields(txt: str, minimum: int, maxsplit: int = -1) -> list[str]:
    parts = [p.strip() for p in txt.strip().strip('"').split("|", maxsplit)]
    if len(parts) < minimum:
        raise CymruParseError(f"Beklenen alan sayısı {minimum}, gelen {len(parts)}: {txt!r}")
    return parts


def _raw(txt: str) -> str:
    return txt.strip().strip('"')[:300]


def _asn(value: str) -> int:
    try:
        n = int(value)
    except ValueError as exc:
        raise CymruParseError(f"Geçersiz ASN: {value!r}") from exc
    if not 0 <= n <= 4294967295:
        raise CymruParseError(f"ASN aralık dışı: {n}")
    return n


def _cc(value: str) -> str | None:
    v = value.strip().upper()
    return v if len(v) == 2 and v.isalpha() else None


def parse_origin_txt(txt: str) -> OriginRecord:
    f = _fields(txt, 5)
    asns = [_asn(x) for x in f[0].split()]
    if not asns:
        raise CymruParseError(f"ASN yok: {txt!r}")
    try:
        prefix = str(ipaddress.ip_network(f[1], strict=False))
    except ValueError as exc:
        raise CymruParseError(f"Geçersiz prefix: {f[1]!r}") from exc
    return OriginRecord(asns, prefix, _cc(f[2]), f[3].lower() or None, f[4] or None, _raw(txt))


def parse_asn_txt(txt: str) -> AsDescription:
    f = _fields(txt, 5, maxsplit=4)
    desc = f[4]
    if " - " in desc:
        name, org = (s.strip() or None for s in desc.split(" - ", 1))
    else:
        name, org = (desc or None), None
    return AsDescription(_asn(f[0]), _cc(f[1]), f[2].lower() or None, f[3] or None, name, org, _raw(txt))


def select_origin(records: list[OriginRecord]) -> tuple[str, list[int], OriginRecord]:
    """En spesifik (en uzun) prefix'i seçer; o prefix'in tüm origin ASN'lerini toplar (MOAS)."""
    best_len = max(ipaddress.ip_network(r.prefix).prefixlen for r in records)
    best = [r for r in records if ipaddress.ip_network(r.prefix).prefixlen == best_len]
    asns: list[int] = []
    for r in best:
        for a in r.origin_asns:
            if a not in asns:
                asns.append(a)
    return best[0].prefix, asns, best[0]


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class CymruAsnClient:
    def __init__(self, transport: DnsTransport, *, limiter: MinIntervalLimiter | None = None,
                 retry_attempts: int = 3, base_delay: float = 0.5,
                 sleep: Callable[[float], None] | None = None,
                 now: Callable[[], datetime] = _utcnow,
                 origin_cache: TtlCache | None = None, asn_cache: TtlCache | None = None):
        import time
        self._t = transport
        self._limiter = limiter or MinIntervalLimiter(0.0)
        self._attempts, self._base_delay = retry_attempts, base_delay
        self._sleep = sleep or time.sleep
        self._now = now
        self._origin_cache = origin_cache or TtlCache()
        self._asn_cache = asn_cache or TtlCache()

    def _txt(self, name: str):
        self._limiter.wait()
        return retry_call(lambda: self._t.resolve_txt(name), attempts=self._attempts,
                          base_delay=self._base_delay, retry_on=(DnsTimeout, DnsTemporaryFailure),
                          sleep=self._sleep)

    def _query_origin(self, ip) -> tuple:
        """-> (status, records, error, ttl, query_name, collected_at)"""
        qname, at = origin_query_name(ip), self._now()
        try:
            ans = self._txt(qname)
        except (DnsNotFound, DnsNoData):
            return "not_found", [], None, NEGATIVE_TTL, qname, at
        except DnsError as exc:
            return "error", [], f"{exc.kind}: {exc}", 0, qname, at
        records, bad = [], []
        for s in ans.strings:
            try:
                records.append(parse_origin_txt(s))
            except CymruParseError as exc:
                bad.append(str(exc))
        if not records:
            return "error", [], "Yanıt ayrıştırılamadı: " + "; ".join(bad), 0, qname, at
        return "ok", records, None, min(ans.ttl, MAX_TTL), qname, at

    def _describe(self, asn: int) -> tuple[AsDescription | None, str | None]:
        cached = self._asn_cache.get(asn)
        if cached is not None:
            return cached, None
        try:
            ans = self._txt(f"AS{asn}.{ASN_ZONE}")
            desc = parse_asn_txt(ans.strings[0])
        except (DnsError, CymruParseError, IndexError) as exc:
            return None, f"AS{asn} açıklaması alınamadı: {type(exc).__name__}: {exc}"
        self._asn_cache.set(asn, desc, min(ans.ttl, MAX_TTL))
        return desc, None

    def lookup(self, ip_str: str) -> AsnInfo:
        ip = ipaddress.ip_address(ip_str)
        if not ip.is_global:
            return AsnInfo(str(ip), "not_found", self._now(),
                           error_message="Genel (global) olmayan adres; ASN sorgusu atlandı.")
        key = str(aggregate_network(ip))
        entry = self._origin_cache.get(key)
        if entry is None:
            entry = self._query_origin(ip)
            if entry[0] != "error":
                self._origin_cache.set(key, entry, entry[3])
        status, records, error, _ttl, qname, at = entry
        if status != "ok":
            return AsnInfo(str(ip), status, at, query_name=qname, error_message=error)

        prefix, asns, rec = select_origin(records)
        if ip not in ipaddress.ip_network(prefix):
            # Önbellekteki prefix bu IP'yi kapsamıyor (komşu IP'nin daha spesifik rotası): toplulaştırma
            # varsayımı geçersiz, bu IP için doğrudan sorgula ve önbelleği değiştirme.
            status, records, error, _ttl, qname, at = self._query_origin(ip)
            if status != "ok":
                return AsnInfo(str(ip), status, at, query_name=qname, error_message=error)
            prefix, asns, rec = select_origin(records)
        info = AsnInfo(str(ip), "ok", at, query_name=qname, asn=asns[0], origin_asns=asns,
                       bgp_prefix=prefix, country_code=rec.country_code, registry=rec.registry,
                       allocated_on=rec.allocated, raw_origin=[r.raw for r in records][:10])
        desc, warn = self._describe(asns[0])
        if desc:
            info.as_name, info.org_name, info.raw_asn = desc.as_name, desc.org_name, desc.raw or None
        if warn:
            info.warnings.append(warn)
        if len(asns) > 1:
            info.warnings.append(f"Birden fazla origin ASN: {asns} (multihoming olabilir).")
        return info
