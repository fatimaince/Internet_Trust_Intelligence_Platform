"""Confidence Score: analiz sonucunun güvenilirlik düzeyi (0-100). Risk Score'dan BAĞIMSIZDIR:
bulguların severity'si/puanı kullanılmaz; yalnızca veri toplama ve veri kalitesi sinyalleri kullanılır.

Bileşenler (0-1 değer x ağırlık): dns_resolution, asn_coverage, metadata_completeness, data_integrity,
temporal_context, collection_completeness. Uygulanamaz bileşenler (ör. global IP yokken ASN kapsaması) hariç tutulup
ağırlıklar yeniden ölçeklenir. Değerlendirme 'partial' veya 'not_assessable' ise skor tavanla sınırlanır.
"""
from __future__ import annotations

from modules.infrastructure.analyzers.findings import InfrastructureAnalysis
from modules.infrastructure.features.schema import InfrastructureFeatures
from modules.infrastructure.models import CleanedCollection

from .config import CONFIDENCE_COMPONENTS, ScoreConfig
from .models import ConfidenceComponent, ConfidenceScore

LEVELS = ("low", "medium", "high")
_INTEGRITY_ISSUES = ("asn_origin_inconsistent", "invalid_asn", "invalid_prefix", "prefix_family_mismatch",
                     "invalid_allocation_date", "invalid_lookup_status")
_DNS_FAILURES = ("timeout", "temporary_failure", "dns_error")


def confidence_level(score: float, bounds) -> str:
    for level, upper in zip(LEVELS, bounds):
        if score < upper:
            return level
    return LEVELS[-1]


def baseline_state(analysis: InfrastructureAnalysis) -> str:
    if "NO_BASELINE" in {f.code for f in analysis.findings}:
        return "missing"
    return "available" if "NO_BASELINE" in analysis.rules_evaluated else "not_evaluated"


def _values(cleaned: CleanedCollection, features: InfrastructureFeatures, analysis: InfrastructureAnalysis,
            cfg: ScoreConfig) -> dict:
    ip, asn, cons = features.ip, features.asn, features.consistency
    out: dict = {}

    out["dns_resolution"] = (cfg.dns_status_values.get(cleaned.dns_status, 0.0), f"dns_status = {cleaned.dns_status}")

    if ip.count_global == 0:
        out["asn_coverage"] = (None, "Global IP yok; ASN sorgusu uygulanamaz.")
        out["metadata_completeness"] = (None, "Global IP yok; ASN metadatası beklenmiyor.")
    else:
        out["asn_coverage"] = (asn.lookup_global_ok_ratio or 0.0,
                               f"{ip.count_global} global IP'nin ASN sorgusu başarı oranı")
        ok = [a for a in cleaned.asns if a.lookup_status == "ok"]
        if not ok:
            out["metadata_completeness"] = (0.0, "Başarılı ASN kaydı yok.")
        else:
            incomplete = sum(1 for a in ok if a.missing_fields)
            out["metadata_completeness"] = (1 - incomplete / len(ok), f"{len(ok)} başarılı kaydın {incomplete} tanesinde eksik alan var")

    if ip.count_total == 0:
        out["data_integrity"] = (0.0, "Doğrulanacak IP verisi yok.")
    else:
        ic = cons.issue_counts
        problems = (cons.invalid_ip_count + cons.ip_outside_prefix_count + cons.unknown_registry_count
                    + cons.allocation_in_future_count + cons.asn_missing_record_count
                    + sum(ic.get(k, 0) for k in _INTEGRITY_ISSUES))
        den = max(1, ip.count_total + cons.invalid_ip_count)
        out["data_integrity"] = (1 - min(1.0, problems / den), f"{problems} tutarsızlık/eksik kayıt, {den} IP üzerinden")

    state = baseline_state(analysis)
    out["temporal_context"] = {
        "available": (1.0, "Geçmiş analizle karşılaştırma yapılabildi."),
        "missing": (cfg.baseline_missing_value, "Karşılaştırma için baseline yok."),
        "not_evaluated": (None, "Geçmiş karşılaştırması bu analizde istenmedi."),
    }[state]

    value, note = 1.0, "Toplama eksiksiz."
    if "ip_limit_exceeded" in cons.issue_counts:
        value, note = min(value, cfg.truncated_value), "IP listesi sınırlandı."
    if cleaned.dns_status == "resolved" and any(
            i.stage == "collection" and i.entity == cleaned.domain and i.error_type in _DNS_FAILURES for i in cleaned.issues):
        value, note = min(value, cfg.partial_dns_failure_value), "A/AAAA sorgularından biri hata verdi."
    out["collection_completeness"] = (value, note)
    return out


def compute_confidence(cleaned: CleanedCollection, features: InfrastructureFeatures, analysis: InfrastructureAnalysis,
                       status: str, cfg: ScoreConfig) -> ConfidenceScore:
    vals = _values(cleaned, features, analysis, cfg)
    present = {n: w for n, w in cfg.confidence_weights.items() if vals[n][0] is not None}
    total = sum(present.values())
    comps, score = [], 0.0
    for name in CONFIDENCE_COMPONENTS:
        value, note = vals[name]
        eff = (present[name] * 100 / total) if name in present and total else 0.0
        pts = eff * value if value is not None else 0.0
        score += pts
        comps.append(ConfidenceComponent(name, cfg.confidence_weights[name], round(eff, 2),
                                         None if value is None else round(value, 4), round(pts, 2), note))
    uncapped = round(score, 2)
    capped, caps = uncapped, []
    cap = cfg.confidence_caps.get(status)
    if status in ("partial", "not_assessable") and cap is not None and uncapped > cap:
        capped, caps = float(cap), [status]
    return ConfidenceScore(capped, confidence_level(capped, cfg.confidence_level_bounds), comps, caps, uncapped)
