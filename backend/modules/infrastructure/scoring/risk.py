"""Risk Score: incelenen altyapının risk düzeyi (0-100).

Yöntem (açıklanabilir):
1. Her bulgunun puanı = severity puanı x kategori çarpanı x kural ağırlığı.
   info, data_quality ve characteristic bulgular 0 puandır: eksik veri ve nötr özellikler riski ARTIRMAZ.
2. Aynı kanıtı paylaşan bulgular 'korelasyon grubu'nda toplanır; gruptan yalnızca en yüksek puan sayılır (çift sayım yok).
3. Bağımsız kanıtlar azalan getirili birleştirilir: risk = 100 x (1 - Π(1 - puan_i/100)). Çok sayıda düşük sinyal
   doğrusal olarak 100'e ulaşmaz.
4. Altyapı gözlemi yoksa skor None'dır (0 verilmez: 0 "güvenli" anlamına gelirdi).
"""
from __future__ import annotations

from modules.infrastructure.analyzers.findings import InfrastructureAnalysis
from modules.infrastructure.features.schema import InfrastructureFeatures

from .config import ScoreConfig
from .models import RiskContribution, RiskScore

LEVELS = ("low", "medium", "high", "critical")


def risk_level(score: float, bounds) -> str:
    for level, upper in zip(LEVELS, bounds):
        if score < upper:
            return level
    return LEVELS[-1]


def assessment_status(features: InfrastructureFeatures) -> str:
    if features.ip.count_total == 0:
        return "not_assessable"
    if features.ip.count_global > 0 and features.asn.lookup_ok_count == 0:
        return "partial"            # global IP'ler var ama hiç ASN verisi alınamadı
    return "assessed"


def compute_risk(features: InfrastructureFeatures, analysis: InfrastructureAnalysis, cfg: ScoreConfig) -> RiskScore:
    status = assessment_status(features)
    if status == "not_assessable":
        return RiskScore(None, "not_assessed", status, [],
                         ["Analiz edilecek IP/altyapı gözlemi yok; risk skoru üretilmedi. Skor yokluğu 'güvenli' anlamına gelmez."])

    group_of = {code: g for g, codes in cfg.correlation_groups.items() for code in codes}
    rows: list[RiskContribution] = []
    for f in analysis.findings:
        pts = (cfg.severity_points[f.severity] * cfg.category_multipliers.get(f.category, 0.0)
               * cfg.rule_weights.get(f.code, 1.0))
        pts = min(100.0, round(pts, 4))
        if pts <= 0:
            continue
        rows.append(RiskContribution(f.code, f.severity, f.category, pts, True, 0.0, group_of.get(f.code)))

    rows.sort(key=lambda r: (-r.points, r.code))
    seen_groups: dict[str, str] = {}
    for r in rows:
        if r.group is None:
            continue
        if r.group in seen_groups:
            r.counted = False
            r.note = f"'{seen_groups[r.group]}' ile aynı kanıtı paylaşıyor ('{r.group}' grubu); yalnızca en yüksek puan sayıldı."
        else:
            seen_groups[r.group] = r.code

    remaining = 1.0
    for r in rows:
        if not r.counted:
            continue
        before = 100 * (1 - remaining)
        remaining *= 1 - r.points / 100
        r.marginal = round(100 * (1 - remaining) - before, 2)
    score = round(100 * (1 - remaining), 2)

    notes = []
    if status == "partial":
        notes.append("Global IP'ler için hiç ASN verisi alınamadı; skor yalnızca eldeki kanıtlara dayanır (kısmi değerlendirme). "
                     "Eksik veri riski artırmadı; güvenilirlik (confidence) düşürüldü.")
    if not any(r.counted for r in rows):
        notes.append("Risk puanı taşıyan bulgu yok.")
    return RiskScore(score, risk_level(score, cfg.risk_level_bounds), status, rows, notes)
