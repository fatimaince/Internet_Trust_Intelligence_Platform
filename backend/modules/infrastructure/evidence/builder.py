"""Her bulgu için izlenebilir kanıt üretir.

Kanıt türleri (EVIDENCE_KINDS tablosu kural koduna göre seçer):
- domain_dns : alan adı düzeyinde DNS sonucu (durum, IPv4/IPv6 sayıları)
- ip_dns     : ilgili IP'nin DNS kaydı (sorgu, tip, cevap, TTL)
- ip_asn     : IP'nin Team Cymru kaydı (sorgu adı, ham TXT satırı, ayrıştırılmış alanlar)
- asn        : ASN düzeyinde özet (IP sayısı, prefix'ler, registry)
- baseline   : geçmiş karşılaştırma kanıtı (kaynak: analysis_history)

Ham veri (raw) minimumda tutulur: yalnızca bulguyu doğrulamaya yetecek parçalar (DNS cevabı, Cymru TXT satırı, sorgu adı).
Kanıt severity'si desteklediği bulgunun severity'sidir; baseline (geçmiş) kanıtları bağlam olduğundan 'info'dur.
observed_at = kaynağa sorulduğu an (ASN için önbellekten geldiyse özgün sorgu zamanı); collected_at = analiz zamanı.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from modules.infrastructure.analyzers.findings import AnalysisFinding, InfrastructureAnalysis
from modules.infrastructure.models import CleanAsn, CleanedCollection, CleanIP

from .models import EvidenceDraft
from .sources import CYMRU, DNS, HISTORY

EVIDENCE_KINDS: dict[str, tuple[str, ...]] = {
    # veri kalitesi / kullanılabilirlik
    "DNS_NXDOMAIN": ("domain_dns",), "DNS_NO_ADDRESSES": ("domain_dns",), "DNS_RESOLUTION_ERROR": ("domain_dns",),
    "ANALYSIS_TRUNCATED": ("domain_dns",),
    "ASN_LOOKUP_FAILED": ("ip_dns", "ip_asn"), "ASN_NOT_ANNOUNCED_FOR_GLOBAL_IP": ("ip_dns", "ip_asn"),
    "INCOMPLETE_ASN_METADATA": ("ip_asn",), "INCONSISTENT_REGISTRY_METADATA": ("ip_asn",),
    # altyapı özellikleri
    "INFRA_PROFILE": ("domain_dns", "asn"), "NO_IPV6": ("domain_dns",), "NO_IPV4": ("domain_dns",),
    "MULTIPLE_ASNS": ("asn",), "MULTI_ORIGIN_ASN": ("ip_asn",), "SHORT_DNS_TTL": ("ip_dns",),
    "RECENT_PREFIX_ALLOCATION": ("ip_asn",), "TRANSITION_OR_MAPPED_ADDRESS": ("ip_dns",),
    # göstergeler
    "NON_GLOBAL_IP_IN_PUBLIC_DNS": ("ip_dns",), "NON_PUBLIC_ASN_ORIGIN": ("ip_dns", "ip_asn"),
    "IP_OUTSIDE_REPORTED_PREFIX": ("ip_dns", "ip_asn"),
    # anomaliler (geçmiş karşılaştırması)
    "NO_BASELINE": ("baseline",),
    "DOMAIN_NO_LONGER_RESOLVES": ("baseline", "domain_dns"), "ASN_SET_REPLACED": ("baseline", "asn"),
    "ASN_SET_CHANGED": ("baseline", "asn"), "IP_ASN_MAPPING_CHANGED": ("baseline", "ip_asn"),
    "IP_ROTATION_SAME_NETWORK": ("baseline", "ip_dns"), "IP_COUNT_CHANGE_LARGE": ("baseline", "ip_dns"),
    "IP_FAMILY_CHANGED": ("baseline", "ip_dns"), "TTL_SHARPLY_REDUCED": ("baseline", "ip_dns"),
    "NON_GLOBAL_IP_NEWLY_APPEARED": ("baseline", "ip_dns"), "FAST_FLUX_LIKE_PATTERN": ("baseline", "asn"),
}
DEFAULT_KINDS = ("domain_dns",)


def _clip(v, n=300):
    return v[:n] if isinstance(v, str) else v


def _small(d: dict, max_keys=20) -> dict:
    out = {}
    for i, (k, v) in enumerate(d.items()):
        if i >= max_keys:
            out["_omitted_keys"] = len(d) - max_keys
            break
        out[str(k)] = _clip(v) if not isinstance(v, (dict, list)) else v
    return out


class _Builder:
    def __init__(self, cleaned: CleanedCollection, analysis: InfrastructureAnalysis):
        self.c, self.a = cleaned, analysis
        self.ips = {i.ip: i for i in cleaned.ips}
        self.asns = {x.ip: x for x in cleaned.asns}

    def _mk(self, f, source, entity, observed, desc, raw, severity=None):
        return EvidenceDraft(f.code, source, entity, observed, self.a.analyzed_at, desc, severity or f.severity, raw)

    def _targets(self, f: AnalysisFinding):
        ips = [x for x in f.affected if x in self.ips]
        asns = [x for x in f.affected if isinstance(x, str) and x.startswith("AS") and x[2:].isdigit()]
        return ips, asns

    # ---- türler
    def domain_dns(self, f):
        c = self.c
        v4 = sum(i.version == 4 for i in c.ips); v6 = sum(i.version == 6 for i in c.ips)
        text = {"resolved": f"{c.domain} için DNS {v4} IPv4 ve {v6} IPv6 adres döndürdü.",
                "nxdomain": f"{c.domain} için DNS 'alan adı yok' (NXDOMAIN) yanıtı verdi.",
                "no_addresses": f"{c.domain} DNS'te mevcut ancak A/AAAA kaydı yok.",
                "error": f"{c.domain} için DNS çözümlemesi hata ile sonuçlandı."}.get(c.dns_status, f"DNS durumu: {c.dns_status}")
        raw = {"query": c.domain, "dns_status": c.dns_status, "ipv4_count": v4, "ipv6_count": v6}
        errs = [i for i in c.issues if i.stage == "collection" and i.entity == c.domain]
        if errs:
            raw["errors"] = [{"type": e.error_type, "message": _clip(e.message, 200)} for e in errs[:5]]
        return [self._mk(f, DNS, c.domain, c.collected_at, text, raw)]

    def ip_dns(self, f):
        ips, _ = self._targets(f)
        ips = ips or list(self.ips)                         # hedef belirtilmemişse tüm IP'ler
        out = []
        for ip in ips:
            i: CleanIP = self.ips[ip]
            ttl = "bilinmiyor" if i.ttl is None else f"{i.ttl} sn"
            out.append(self._mk(f, DNS, ip, self.c.collected_at,
                                f"{self.c.domain} için {i.record_type} kaydı: {ip} (TTL {ttl}, kategori: {i.category}).",
                                {"query": self.c.domain, "type": i.record_type, "answer": ip, "ttl": i.ttl,
                                 "address_category": i.category}))
        return out

    def ip_asn(self, f):
        ips, _ = self._targets(f)
        ips = ips or list(self.ips)
        out = []
        for ip in ips:
            a: CleanAsn | None = self.asns.get(ip)
            if a is None:
                continue
            raw = {"query_name": a.query_name, "lookup_status": a.lookup_status}
            if a.lookup_status == "ok":
                desc = (f"{ip} → AS{a.asn}{f' ({a.as_name})' if a.as_name else ''}, prefix {a.bgp_prefix}, "
                        f"registry {a.registry or 'bilinmiyor'} (Team Cymru).")
                raw.update({"txt": a.raw_origin, "as_txt": a.raw_asn, "asn": a.asn, "origin_asns": a.origin_asns,
                            "prefix": a.bgp_prefix, "registry": a.registry, "registry_country": a.country_code,
                            "missing_fields": a.missing_fields, "flags": a.flags})
            elif a.lookup_status == "not_found":
                desc = f"{ip} için Team Cymru kaydı bulunamadı/sorgulanmadı: {a.error_message or 'kayıt yok'}."
                raw["message"] = _clip(a.error_message, 200)
            else:
                desc = f"{ip} için ASN sorgusu başarısız: {_clip(a.error_message or 'bilinmeyen hata', 200)}"
                raw["message"] = _clip(a.error_message, 200)
            out.append(self._mk(f, CYMRU, ip, a.collected_at, desc, raw))
        return out

    def asn(self, f):
        _, asn_targets = self._targets(f)
        ok = [a for a in self.c.asns if a.lookup_status == "ok" and a.asn is not None]
        wanted = {int(x[2:]) for x in asn_targets} or {a.asn for a in ok}
        out = []
        for n in sorted(wanted):
            recs = [a for a in ok if n in a.origin_asns]
            if not recs:
                continue
            prefixes = sorted({a.bgp_prefix for a in recs if a.bgp_prefix})
            primary = [a for a in recs if a.asn == n]          # AS adı/açıklaması yalnızca birincil ASN kayıtlarına aittir
            name = next((a.as_name for a in primary if a.as_name), None)
            reg = next((a.registry for a in recs if a.registry), None)
            out.append(self._mk(f, CYMRU, f"AS{n}", min(a.collected_at for a in recs),
                                f"AS{n}{f' ({name})' if name else ''}: {len(recs)} IP, {len(prefixes)} prefix, registry {reg or 'bilinmiyor'}.",
                                {"asn": n, "as_name": name, "ip_count": len(recs), "prefixes": prefixes[:10], "registry": reg,
                                 "as_txt": next((a.raw_asn for a in primary if a.raw_asn), None)}))
        return out

    def baseline(self, f):
        d = f.details
        if f.code == "NO_BASELINE":
            return [self._mk(f, HISTORY, self.c.domain, self.c.collected_at,
                             "Bu domain için karşılaştırmada kullanılabilir önceki analiz yok.",
                             {"usable_snapshots": 0}, "info")]
        try:
            observed = datetime.fromisoformat(d["baseline_observed_at"])
        except (KeyError, ValueError):
            return []
        raw = {k: v for k, v in d.items() if k not in ("baseline_observed_at",)}
        return [self._mk(f, HISTORY, self.c.domain, observed,
                         f"Karşılaştırma baseline'ı: önceki analiz {d.get('baseline_analysis_id') or '(kimlik yok)'}, "
                         f"{d.get('elapsed_hours', '?')} saat önce gözlendi.", _small(raw), "info")]


def build_evidence(cleaned: CleanedCollection, analysis: InfrastructureAnalysis, max_per_finding: int = 10) -> list[EvidenceDraft]:
    b = _Builder(cleaned, analysis)
    out: list[EvidenceDraft] = []
    for f in analysis.findings:
        items: list[EvidenceDraft] = []
        for kind in EVIDENCE_KINDS.get(f.code, DEFAULT_KINDS):
            items += getattr(b, kind)(f)
        seen, uniq = set(), []
        for e in items:
            key = (e.source_code, e.entity, e.description)
            if key not in seen:
                seen.add(key); uniq.append(e)
        if len(uniq) > max_per_finding:
            extra = len(uniq) - max_per_finding
            uniq = uniq[:max_per_finding] + [EvidenceDraft(
                f.code, uniq[0].source_code, cleaned.domain, cleaned.collected_at, analysis.analyzed_at,
                f"{extra} ek kanıt gösterilmedi (sınır: {max_per_finding}).", f.severity, {"omitted": extra})]
        out += uniq
    return out
