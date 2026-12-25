"""ASN doğrulama, normalizasyon ve tutarlılık kontrolleri.

Eksik veri güvenli ya da riskli sayılmaz: alan None kalır ve missing_fields'a yazılır.
Bayraklar (flags) tanımlayıcıdır; tek başına risk kanıtı değildir.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import date

from modules.infrastructure.models import AsnInfo, CleanAsn, CleanIP, CollectionIssue

VALID_STATUSES = ("ok", "not_found", "error")
KNOWN_REGISTRIES = {"arin", "ripencc", "apnic", "lacnic", "afrinic"}
_REGISTRY_ALIASES = {"ripe": "ripencc", "ripe ncc": "ripencc", "ripe-ncc": "ripencc"}
_EXPECTED_OK_FIELDS = ("as_name", "country_code", "registry", "bgp_prefix", "allocated_on")
_STATUS_RANK = {"ok": 0, "not_found": 1, "error": 2}
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def classify_asn(n: int) -> str:
    if n == 0 or n == 65535 or n == 4294967295 or 65552 <= n <= 131071:
        return "reserved"
    if n == 23456:
        return "as_trans"
    if 64496 <= n <= 64511 or 65536 <= n <= 65551:
        return "documentation"
    if 64512 <= n <= 65534 or 4200000000 <= n <= 4294967294:
        return "private"
    return "public"


def _valid_asn(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 4294967295


def _text(v, limit=255):
    if v is None:
        return None
    s = re.sub(r"\s+", " ", _CTRL.sub(" ", str(v))).strip()
    return s[:limit] or None


def _norm_cc(v):
    s = _text(v)
    if s is None:
        return None
    s = s.upper()
    return s if len(s) == 2 and s.isalpha() else None


def _norm_registry(v):
    s = _text(v)
    if s is None:
        return None
    s = s.lower()
    return _REGISTRY_ALIASES.get(s, s)


def _clean_one(info: AsnInfo, cip: CleanIP, today: date, issues: list[CollectionIssue]) -> CleanAsn:
    def issue(kind, msg):
        issues.append(CollectionIssue("cleaning", cip.ip, kind, msg))

    flags: list[str] = []
    status = info.lookup_status
    error_message = _text(info.error_message, 1000)
    if status not in VALID_STATUSES:
        issue("invalid_lookup_status", f"Geçersiz lookup_status {status!r}; 'error' olarak işaretlendi.")
        status, error_message = "error", error_message or "Geçersiz lookup durumu"

    asn, origin = None, []
    if status == "ok":
        candidates = list(info.origin_asns or ([] if info.asn is None else [info.asn]))
        for a in candidates:
            if _valid_asn(a):
                if a not in origin:
                    origin.append(a)
            else:
                issue("invalid_asn", f"Geçersiz ASN değeri atıldı: {a!r}")
        if not origin:
            status, error_message = "error", error_message or "Geçerli ASN bulunamadı"
        else:
            if info.asn is not None and info.asn not in origin:
                issue("asn_origin_inconsistent", f"asn={info.asn!r} origin_asns={origin} içinde değil; ilk origin kullanıldı.")
            asn = info.asn if info.asn in origin else origin[0]
            if len(origin) > 1:
                flags.append("multiple_origin_asns")

    asn_class = classify_asn(asn) if asn is not None else None
    if asn_class and asn_class != "public":
        flags.append(f"asn_{asn_class}")

    prefix = None
    if status == "ok" and info.bgp_prefix:
        try:
            net = ipaddress.ip_network(str(info.bgp_prefix).strip(), strict=False)
        except ValueError:
            issue("invalid_prefix", f"Geçersiz prefix atıldı: {info.bgp_prefix!r}")
        else:
            if net.version != cip.version:
                issue("prefix_family_mismatch", f"IPv{cip.version} adresi için IPv{net.version} prefix'i atıldı: {net}")
            else:
                prefix = str(net)
                if ipaddress.ip_address(cip.ip) not in net:
                    flags.append("ip_outside_prefix")
                    issue("ip_outside_prefix", f"{cip.ip}, bildirilen prefix {net} içinde değil.")

    allocated = None
    if status == "ok" and info.allocated_on:
        try:
            d = date.fromisoformat(str(info.allocated_on).strip())
        except ValueError:
            issue("invalid_allocation_date", f"Geçersiz tahsis tarihi atıldı: {info.allocated_on!r}")
        else:
            allocated = d.isoformat()
            if d > today:
                flags.append("allocation_in_future")

    registry = _norm_registry(info.registry) if status == "ok" else None
    if registry and registry not in KNOWN_REGISTRIES:
        flags.append("unknown_registry")

    clean = CleanAsn(
        ip=cip.ip, lookup_status=status, collected_at=info.collected_at, asn=asn, origin_asns=origin,
        asn_class=asn_class, bgp_prefix=prefix,
        country_code=_norm_cc(info.country_code) if status == "ok" else None,
        registry=registry, allocated_on=allocated,
        as_name=_text(info.as_name) if status == "ok" else None,
        org_name=_text(info.org_name) if status == "ok" else None,
        error_message=error_message if status != "ok" else None, flags=flags,
        query_name=_text(info.query_name), raw_origin=[_text(r, 300) for r in (info.raw_origin or [])[:10] if _text(r, 300)],
        raw_asn=_text(info.raw_asn, 300),
    )
    clean.missing_fields = (["asn"] if status != "ok"
                            else [f for f in _EXPECTED_OK_FIELDS if getattr(clean, f) is None])
    return clean


def clean_asns(infos: list[AsnInfo], ips: list[CleanIP], *, today: date | None = None):
    today = today or date.today()
    issues: list[CollectionIssue] = []
    stats = {"received": len(infos), "duplicates": 0, "orphans": 0, "missing_record": 0}
    cip_by_ip = {c.ip: c for c in ips}

    chosen: dict[str, AsnInfo] = {}
    for info in infos:
        try:
            key = str(ipaddress.ip_address(str(info.ip).strip().split("%", 1)[0]))
        except ValueError:
            stats["orphans"] += 1
            issues.append(CollectionIssue("cleaning", str(info.ip)[:100], "asn_record_orphan",
                                          "Geçersiz IP'ye ait ASN kaydı atıldı."))
            continue
        if key not in cip_by_ip:
            stats["orphans"] += 1
            issues.append(CollectionIssue("cleaning", key, "asn_record_orphan",
                                          "Temizlenmiş IP listesinde olmayan IP'ye ait ASN kaydı atıldı."))
            continue
        prev = chosen.get(key)
        if prev is None:
            chosen[key] = info
        else:
            stats["duplicates"] += 1
            rank = lambda i: (_STATUS_RANK.get(i.lookup_status, 3), -i.collected_at.timestamp())
            if rank(info) < rank(prev):
                chosen[key] = info

    out: list[CleanAsn] = []
    for cip in ips:
        info = chosen.get(cip.ip)
        if info is None:
            stats["missing_record"] += 1
            issues.append(CollectionIssue("cleaning", cip.ip, "asn_record_missing",
                                          "Bu IP için ASN kaydı yok (sorgulanmamış olabilir); eksik veri olarak bırakıldı."))
            continue
        out.append(_clean_one(info, cip, today, issues))
    return out, issues, stats
