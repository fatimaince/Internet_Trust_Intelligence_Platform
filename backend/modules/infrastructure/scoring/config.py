"""Skor modeli yapılandırması. Tüm değerler proje kararıdır (docs/scoring.md) ve kod değiştirmeden ayarlanabilir."""
from __future__ import annotations

from dataclasses import dataclass, field

from modules.infrastructure.analyzers.findings import CATEGORIES, SEVERITIES

SCORE_MODEL_VERSION = "1.0"
CONFIDENCE_COMPONENTS = ("dns_resolution", "asn_coverage", "metadata_completeness", "data_integrity",
                         "temporal_context", "collection_completeness")


@dataclass
class ScoreConfig:
    # ---- Risk Score (0-100; yüksek = daha riskli) ----
    severity_points: dict = field(default_factory=lambda: {"info": 0, "low": 10, "medium": 25, "high": 45, "critical": 70})
    category_multipliers: dict = field(default_factory=lambda: {
        "indicator": 1.0, "anomaly": 0.75, "characteristic": 0.0, "data_quality": 0.0})
    rule_weights: dict = field(default_factory=dict)          # {rule_code: çarpan}
    correlation_groups: dict = field(default_factory=lambda: {
        "non_routable_ip": ["NON_GLOBAL_IP_IN_PUBLIC_DNS", "NON_GLOBAL_IP_NEWLY_APPEARED"],
        "asn_change": ["ASN_SET_REPLACED", "IP_ASN_MAPPING_CHANGED"],
    })
    risk_level_bounds: tuple = (25, 50, 75)                   # <25 low, <50 medium, <75 high, değilse critical

    # ---- Confidence Score (0-100; yüksek = sonuç daha güvenilir) ----
    confidence_weights: dict = field(default_factory=lambda: {
        "dns_resolution": 20, "asn_coverage": 30, "metadata_completeness": 10,
        "data_integrity": 15, "temporal_context": 15, "collection_completeness": 10})
    dns_status_values: dict = field(default_factory=lambda: {"resolved": 1.0, "no_addresses": 0.4, "nxdomain": 0.3, "error": 0.0})
    baseline_missing_value: float = 0.3
    truncated_value: float = 0.5
    partial_dns_failure_value: float = 0.6
    confidence_caps: dict = field(default_factory=lambda: {"not_assessable": 20, "partial": 50})
    confidence_level_bounds: tuple = (40, 70)                 # <40 low, <70 medium, değilse high

    def __post_init__(self):
        if set(self.severity_points) != set(SEVERITIES) or any(not 0 <= v <= 100 for v in self.severity_points.values()):
            raise ValueError("severity_points tüm severity'leri içermeli ve 0-100 aralığında olmalı.")
        if not set(self.category_multipliers) <= set(CATEGORIES) or any(v < 0 for v in self.category_multipliers.values()):
            raise ValueError("category_multipliers geçersiz.")
        if any(v < 0 for v in self.rule_weights.values()):
            raise ValueError("rule_weights negatif olamaz.")
        if set(self.confidence_weights) != set(CONFIDENCE_COMPONENTS) or any(v < 0 for v in self.confidence_weights.values()) \
                or sum(self.confidence_weights.values()) <= 0:
            raise ValueError(f"confidence_weights şu bileşenleri içermeli: {CONFIDENCE_COMPONENTS}")
        for name, bounds in (("risk_level_bounds", self.risk_level_bounds), ("confidence_level_bounds", self.confidence_level_bounds)):
            if list(bounds) != sorted(bounds) or not all(0 < b < 100 for b in bounds):
                raise ValueError(f"{name} artan sırada ve 0-100 arasında olmalı.")
        if len(self.risk_level_bounds) != 3 or len(self.confidence_level_bounds) != 2:
            raise ValueError("risk 3, confidence 2 eşik gerektirir.")
        for v in (self.baseline_missing_value, self.truncated_value, self.partial_dns_failure_value, *self.dns_status_values.values()):
            if not 0 <= v <= 1:
                raise ValueError("Bileşen değerleri 0-1 aralığında olmalı.")
        if any(not 0 <= v <= 100 for v in self.confidence_caps.values()):
            raise ValueError("confidence_caps 0-100 aralığında olmalı.")
