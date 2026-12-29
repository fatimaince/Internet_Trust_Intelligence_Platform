"""Anomali tespiti: mevcut analizi aynı domain'in önceki (baseline) analiziyle karşılaştırır.

İlkeler:
- Her değişim saldırı değildir: CDN/hosting geçişi, yük dengeleme, DNS yönetimi değişikliği ve çözümleyici farkı yaygındır.
  Bu yüzden anomali bulguları 'info' veya 'low' düzeydedir ve gerekçelerinde meşru açıklamalar yer alır.
- Baseline yoksa (veya çok eskiyse) anomali iddia edilmez; yalnızca NO_BASELINE bilgisi üretilir.
- Mevcut analizde veri yoksa (DNS hatası vb.) "her şey kayboldu" gibi yapay değişim üretilmez.
- Her bulgu, baseline'ın kimliğini ve iki gözlem arasındaki süreyi taşır.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Callable, Optional

from modules.infrastructure.analyzers.config import AnalyzerConfig
from modules.infrastructure.analyzers.findings import AnalysisFinding, severity_rank
from modules.infrastructure.analyzers.rules import NON_ROUTABLE_CATEGORIES, Outcome
from modules.infrastructure.models import CleanedCollection

from .snapshot import Snapshot, jaccard, snapshot_from_cleaned


@dataclass
class DetectContext:
    cleaned: CleanedCollection
    cur: Snapshot
    base: Snapshot
    history: list          # baseline dahil, en yeniden eskiye
    config: AnalyzerConfig

    @property
    def elapsed_hours(self) -> float:
        return max(0.0, (self.cur.observed_at - self.base.observed_at).total_seconds() / 3600)

    def elapsed_text(self) -> str:
        h = self.elapsed_hours
        return f"{h:.0f} saat" if h < 48 else f"{h / 24:.0f} gün"

    def basis(self, **pairs) -> list[dict]:
        return [{"feature": k, "value": v} for k, v in pairs.items()]


@dataclass(frozen=True)
class AnomalyRule:
    code: str
    title: str
    category: str          # 'anomaly' | 'characteristic'
    severity: str
    description: str
    evaluate: Callable[[DetectContext], Optional[Outcome]]
    is_anomaly: bool = True


def _s(values):
    return sorted(values, key=lambda x: (str(type(x)), x))


def _as(values) -> str:
    """ASN listesini okunur biçimde yazar: 'AS13335, AS64501' (liste gösterimi değil)."""
    return ", ".join(f"AS{n}" for n in _s(values)) or "—"


def _ctx_note(c: DetectContext) -> str:
    return f"Önceki analiz {c.elapsed_text()} önce yapıldı; uzun aralıklarda değişim beklenen bir durumdur."


# ------------------------------------------------------------------ kurallar
def a_no_longer_resolves(c: DetectContext):
    if c.cleaned.dns_status != "nxdomain" or not c.base.ips:
        return None
    return Outcome(f"Alan adı önceki analizde çözülüyordu ({len(c.base.ips)} IP) ancak şimdi DNS bulunamadı (NXDOMAIN) bildiriyor. "
                   "Alan adının süresi dolmuş, kaldırılmış veya engellenmiş olabilir ya da kullanılan çözümleyici farklı davranıyor olabilir. "
                   + _ctx_note(c), affected=_s(c.base.ips),
                   basis=c.basis(**{"baseline.ip_count": len(c.base.ips), "current.dns_status": c.cleaned.dns_status}))


def a_asn_replaced(c: DetectContext):
    if not c.cur.asns or not c.base.asns or (c.cur.asns & c.base.asns):
        return None
    return Outcome(f"Önceki analizde alan adı {_as(c.base.asns)} üzerindeydi; şimdi {_as(c.cur.asns)} üzerinde. İki kümede ortak ASN yok. "
                   "Sağlayıcı/CDN geçişi, altyapı taşıma veya DNS yönetiminin el değiştirmesi yaygın nedenlerdir; bu sinyal tek başına "
                   "kötü niyet kanıtı değildir. Geçişin beklenip beklenmediği alan sahibiyle doğrulanmalıdır. " + _ctx_note(c),
                   affected=[f"AS{n}" for n in _s(c.cur.asns | c.base.asns)],
                   details={"baseline_asns": _s(c.base.asns), "current_asns": _s(c.cur.asns),
                            "baseline_registries": _s(c.base.registries), "current_registries": _s(c.cur.registries)},
                   basis=c.basis(**{"baseline.asns": _s(c.base.asns), "current.asns": _s(c.cur.asns)}))


def a_asn_changed(c: DetectContext):
    if not c.cur.asns or not c.base.asns or c.cur.asns == c.base.asns or not (c.cur.asns & c.base.asns):
        return None
    added, removed = _s(c.cur.asns - c.base.asns), _s(c.base.asns - c.cur.asns)
    return Outcome(f"ASN kümesi kısmen değişti (eklenen: {_as(added)}, çıkan: {_as(removed)}). Ek sağlayıcı/CDN kullanımı veya "
                   "kısmen geçiş yaygındır; bilgi amaçlıdır. " + _ctx_note(c),
                   affected=[f"AS{n}" for n in added + removed], details={"added": added, "removed": removed},
                   basis=c.basis(**{"baseline.asns": _s(c.base.asns), "current.asns": _s(c.cur.asns)}))


def a_ip_asn_mapping_changed(c: DetectContext):
    changed = {ip: {"baseline_asn": c.base.ip_asn[ip], "current_asn": c.cur.ip_asn[ip]}
               for ip in c.cur.ip_asn.keys() & c.base.ip_asn.keys() if c.cur.ip_asn[ip] != c.base.ip_asn[ip]}
    if not changed:
        return None
    return Outcome(f"{len(changed)} IP adresi önceki analizde farklı bir ASN'e ait görünüyordu ({_s(changed)[0]}: AS{changed[_s(changed)[0]]['baseline_asn']} → "
                   f"AS{changed[_s(changed)[0]]['current_asn']}{' …' if len(changed) > 1 else ''}). IP bloğunun devri, yeniden duyurusu veya kaynak "
                   "verisindeki gecikme olası nedenlerdir; nadiren rota müdahalesi de bu görünümü yaratır. Başka bir BGP kaynağıyla "
                   "doğrulanması önerilir. " + _ctx_note(c),
                   affected=_s(changed), details=changed,
                   basis=c.basis(**{"baseline.ip_asn": {ip: c.base.ip_asn[ip] for ip in changed},
                                    "current.ip_asn": {ip: c.cur.ip_asn[ip] for ip in changed}}))


def a_ip_rotation_same_network(c: DetectContext):
    if not c.cur.ips or c.cur.ips & c.base.ips or not c.cur.asns or c.cur.asns != c.base.asns:
        return None
    return Outcome("IP adreslerinin tamamı değişti ancak ASN kümesi aynı kaldı. Bu, aynı ağ içinde IP rotasyonu, yük dengeleme veya "
                   "CDN davranışıdır ve normaldir; anomali olarak değerlendirilmez. " + _ctx_note(c),
                   details={"asns": _s(c.cur.asns), "baseline_ip_count": len(c.base.ips), "current_ip_count": len(c.cur.ips)},
                   basis=c.basis(**{"baseline.ip_count": len(c.base.ips), "current.ip_count": len(c.cur.ips),
                                    "common_asns": _s(c.cur.asns)}))


def a_ip_count_change(c: DetectContext):
    lo, hi = sorted((len(c.cur.ips), len(c.base.ips)))
    if lo == 0 or hi / lo < c.config.ip_count_change_factor or hi - lo < c.config.ip_count_change_min_diff:
        return None
    return Outcome(f"IP sayısı {len(c.base.ips)} → {len(c.cur.ips)} olarak belirgin biçimde değişti. Ölçek/yük dengeleme değişikliği veya "
                   "bölgesel yanıt farkı (GeoDNS) yaygın nedenlerdir. " + _ctx_note(c),
                   basis=c.basis(**{"baseline.ip_count": len(c.base.ips), "current.ip_count": len(c.cur.ips)}))


def a_ip_family_changed(c: DetectContext):
    changes = []
    if c.base.has_ipv6 != c.cur.has_ipv6:
        changes.append("IPv6 " + ("kaldırıldı" if c.base.has_ipv6 else "eklendi"))
    if c.base.has_ipv4 != c.cur.has_ipv4:
        changes.append("IPv4 " + ("kaldırıldı" if c.base.has_ipv4 else "eklendi"))
    if not changes:
        return None
    return Outcome(f"Adres ailesi değişti: {', '.join(changes)}. IPv6 desteğinin açılıp kapanması olağan yapılandırma değişikliğidir. "
                   + _ctx_note(c),
                   basis=c.basis(**{"baseline.has_ipv4": c.base.has_ipv4, "baseline.has_ipv6": c.base.has_ipv6,
                                    "current.has_ipv4": c.cur.has_ipv4, "current.has_ipv6": c.cur.has_ipv6}))


def a_ttl_reduced(c: DetectContext):
    cfg = c.config
    if c.base.ttl_min is None or c.cur.ttl_max is None:
        return None
    if c.base.ttl_min < cfg.ttl_drop_from_seconds or c.cur.ttl_max > cfg.ttl_drop_to_seconds:
        return None
    return Outcome(f"DNS TTL belirgin biçimde düştü (önceki en küçük: {c.base.ttl_min} sn → şimdiki en büyük: {c.cur.ttl_max} sn). "
                   "TTL düşürmek genellikle planlı bir taşıma veya yük dengeleme hazırlığıdır; tek başına anlam taşımaz. " + _ctx_note(c),
                   basis=c.basis(**{"baseline.ttl_min": c.base.ttl_min, "current.ttl_max": c.cur.ttl_max}))


def a_non_global_new(c: DetectContext):
    cur_bad = {ip for ip, cat in c.cur.categories.items() if cat in NON_ROUTABLE_CATEGORIES}
    base_bad = {ip for ip, cat in c.base.categories.items() if cat in NON_ROUTABLE_CATEGORIES}
    if not cur_bad or base_bad:
        return None
    return Outcome(f"Önceki analizde yönlendirilebilir adresler dönüyordu; şimdi yönlendirilemeyen adres(ler) görülüyor: {', '.join(_s(cur_bad)[:5])}. "
                   "Bu, DNS filtreleme/sinkhole uygulayan bir çözümleyici, iç ağ (split-horizon) yanıtı veya yapılandırma hatası olabilir; "
                   "farklı bir çözümleyiciyle doğrulayın. " + _ctx_note(c),
                   affected=_s(cur_bad),
                   basis=c.basis(**{"current.non_routable_ips": _s(cur_bad), "baseline.non_routable_ips": []}))


def a_fast_flux_like(c: DetectContext):
    cfg = c.config
    window = timedelta(days=cfg.flux_window_days)
    snaps = [c.cur] + [s for s in c.history if timedelta(0) <= c.cur.observed_at - s.observed_at <= window]
    snaps.sort(key=lambda s: s.observed_at)
    if len(snaps) < cfg.flux_min_snapshots:
        return None
    ips = set().union(*(s.ips for s in snaps))
    asns = set().union(*(s.asns for s in snaps))
    ttls = [s.ttl_max for s in snaps]
    if len(ips) < cfg.flux_min_ips or len(asns) < cfg.flux_min_asns:
        return None
    if any(t is None or t > cfg.flux_max_ttl_seconds for t in ttls):
        return None
    sims = [jaccard(a.ips, b.ips) for a, b in zip(snaps, snaps[1:])]
    mean_sim = sum(sims) / len(sims)
    if mean_sim > cfg.flux_max_jaccard:
        return None
    return Outcome(f"Son {cfg.flux_window_days} günde {len(snaps)} gözlemde {len(ips)} farklı IP ve {len(asns)} farklı ASN görüldü; ardışık gözlemler "
                   f"arasında IP benzerliği düşük (ortalama {mean_sim:.2f}) ve TTL'ler kısa (≤ {cfg.flux_max_ttl_seconds} sn). Bu örüntü 'fast-flux' "
                   "davranışına benzer; ancak CDN, GeoDNS ve büyük yük dengeleme altyapıları da aynı görünümü üretebilir. Tek başına "
                   "kötü niyet kanıtı değildir.",
                   affected=[f"AS{n}" for n in _s(asns)],
                   details={"snapshots": len(snaps), "distinct_ips": len(ips), "distinct_asns": len(asns),
                            "mean_consecutive_ip_similarity": round(mean_sim, 3)},
                   basis=c.basis(**{"window.snapshots": len(snaps), "window.distinct_ips": len(ips),
                                    "window.distinct_asns": len(asns), "window.mean_ip_similarity": round(mean_sim, 3)}))


ANOMALY_RULES: list[AnomalyRule] = [
    AnomalyRule("DOMAIN_NO_LONGER_RESOLVES", "Alan adı artık çözülmüyor", "anomaly", "info",
                "Baseline'da çözülüyordu, şimdi NXDOMAIN", a_no_longer_resolves),
    AnomalyRule("ASN_SET_REPLACED", "ASN kümesi tamamen değişti", "anomaly", "low",
                "Önceki ve şimdiki ASN kümeleri ayrık (ortak ASN yok)", a_asn_replaced),
    AnomalyRule("ASN_SET_CHANGED", "ASN kümesi kısmen değişti", "anomaly", "info",
                "ASN kümeleri farklı ama ortak ASN var", a_asn_changed),
    AnomalyRule("IP_ASN_MAPPING_CHANGED", "Aynı IP farklı ASN'e eşleşti", "anomaly", "low",
                "Her iki analizde de görülen IP'nin ASN'i değişti", a_ip_asn_mapping_changed),
    AnomalyRule("IP_ROTATION_SAME_NETWORK", "IP rotasyonu (aynı ağ)", "characteristic", "info",
                "IP'lerin tamamı değişti, ASN kümesi aynı", a_ip_rotation_same_network, is_anomaly=False),
    AnomalyRule("IP_COUNT_CHANGE_LARGE", "IP sayısı belirgin değişti", "anomaly", "info",
                "Değişim oranı ≥ ip_count_change_factor ve fark ≥ ip_count_change_min_diff", a_ip_count_change),
    AnomalyRule("IP_FAMILY_CHANGED", "IPv4/IPv6 desteği değişti", "anomaly", "info",
                "has_ipv4 veya has_ipv6 değişti", a_ip_family_changed),
    AnomalyRule("TTL_SHARPLY_REDUCED", "TTL belirgin düştü", "anomaly", "info",
                "Önceki en küçük TTL ≥ ttl_drop_from_seconds ve şimdiki en büyük TTL ≤ ttl_drop_to_seconds", a_ttl_reduced),
    AnomalyRule("NON_GLOBAL_IP_NEWLY_APPEARED", "Yönlendirilemeyen IP yeni görüldü", "anomaly", "low",
                "Baseline'da yoktu, şimdi var (özel/loopback/...)", a_non_global_new),
    AnomalyRule("FAST_FLUX_LIKE_PATTERN", "Fast-flux benzeri örüntü", "anomaly", "low",
                "Pencerede çok IP + çok ASN + düşük ardışık benzerlik + kısa TTL (≥ flux_min_snapshots gözlem)", a_fast_flux_like),
]
NO_BASELINE_CODE = "NO_BASELINE"


def _no_baseline(cleaned, history, config, cur) -> AnalysisFinding:
    if not history:
        why = "Bu domain için daha önce tamamlanmış ve DNS'i çözülmüş bir analiz bulunamadı."
    else:
        newest = max(history, key=lambda s: s.observed_at)
        days = (cur.observed_at - newest.observed_at).days
        why = (f"En yakın önceki analiz {days} gün önce yapılmış (sınır: {config.max_baseline_age_days} gün); "
               "bu kadar eski bir gözlemle karşılaştırma anlamlı değildir.")
    return AnalysisFinding(
        code=NO_BASELINE_CODE, title="Karşılaştırma için baseline yok", category="data_quality",
        severity=config.severity_overrides.get(NO_BASELINE_CODE, "info"),
        rationale=why + " Zaman içindeki değişim (DNS/ASN değişimi) değerlendirilemedi; bu bir anomali veya risk bulgusu değildir. "
                        "Aynı domain birkaç kez analiz edildikçe karşılaştırma mümkün olur.",
        entity=cleaned.domain, basis=[{"feature": "history.usable_snapshots", "value": 0}], is_anomaly=False)


def detect_anomalies(cleaned: CleanedCollection, history: list[Snapshot], config: AnalyzerConfig | None = None,
                     current_analysis_id: str | None = None) -> list[AnalysisFinding]:
    config = config or AnalyzerConfig()
    cur = snapshot_from_cleaned(cleaned, current_analysis_id)
    limit = timedelta(days=config.max_baseline_age_days)
    usable = sorted((s for s in history if timedelta(0) < cur.observed_at - s.observed_at <= limit and s.ips),
                    key=lambda s: s.observed_at, reverse=True)
    if not usable:
        return [_no_baseline(cleaned, history, config, cur)]

    ctx = DetectContext(cleaned, cur, usable[0], usable, config)
    rules = ANOMALY_RULES if cur.ips else [r for r in ANOMALY_RULES if r.code == "DOMAIN_NO_LONGER_RESOLVES"]
    findings: list[AnalysisFinding] = []
    for rule in rules:
        out = rule.evaluate(ctx)
        if out is None:
            continue
        details = {"baseline_analysis_id": ctx.base.analysis_id, "baseline_observed_at": ctx.base.observed_at.isoformat(),
                   "elapsed_hours": round(ctx.elapsed_hours, 1), **out.details}
        findings.append(AnalysisFinding(
            code=rule.code, title=rule.title, category=rule.category,
            severity=config.severity_overrides.get(rule.code, rule.severity), rationale=out.rationale,
            entity=cleaned.domain, affected=out.affected, basis=out.basis, details=details, is_anomaly=rule.is_anomaly))
    findings.sort(key=lambda f: (-severity_rank(f.severity), f.code))
    return findings
