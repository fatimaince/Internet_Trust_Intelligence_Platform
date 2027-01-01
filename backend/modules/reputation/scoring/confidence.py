"""Kaynak ve karar kalitesine bağlı, riskten bağımsız güven puanı."""

from __future__ import annotations

from collections import Counter
from math import fsum
from types import MappingProxyType

from .context import direct_context
from .config import ScoringConfig, confidence_limit
from .models import (
    ConfidenceComponent, ConfidenceComponentName, ConfidenceScore,
    ReputationScoringContext,
)

_PROVENANCE = MappingProxyType({"complete": 1.0, "partial": 0.5, "unavailable": 0.0})


def _diversity(count: int) -> float:
    return min(1.0, max(0, count - 1) / 2.0)


def _caps(
    context: ReputationScoringContext, known: int, provenance: str,
) -> tuple[str, ...]:
    """Geçerli tüm sınırları açıkla. Yalnızca en düşük sınır uygulanır."""
    if context.collection_status == "failed":
        return ("failed_collection",)
    names = []
    if known == 0:
        indicators = (
            context.blacklist_matches or context.phishing_indicators
            or context.malware_indicators
        )
        names.append("indicators_only" if indicators else "no_usable_data")
    elif known == 1:
        names.append("single_known_provider")
    if context.collection_status == "partial":
        names.append("partial_collection")
    if context.expected_providers is None:
        names.append("unknown_expected_providers")
    if provenance == "partial":
        names.append("partial_provenance")
    elif provenance == "unavailable":
        names.append("unavailable_provenance")
    return tuple(names)


def calculate_confidence(
    context: ReputationScoringContext,
    *,
    config: ScoringConfig | None = None,
) -> ConfidenceScore:
    context = direct_context(context)
    weights = (config if config is not None else ScoringConfig()).confidence_weights
    # Context oluşturulurken sağlayıcı adları normalize edilir.
    returned = set(context.sources) or set(context.provider_verdicts)
    expected = (set(context.expected_providers)
                if context.expected_providers is not None else None)
    if expected is not None and (not expected or not returned <= expected):
        raise ValueError("Invalid expected_providers for returned sources")
    if not set(context.provider_verdicts) <= returned:
        raise ValueError("Provider outside collection sources")

    count = len(returned)
    decisions = Counter(context.provider_verdicts.get(p, "unknown") for p in returned)
    malicious, harmless = decisions["malicious"], decisions["harmless"]
    comparable = malicious + harmless
    known = comparable + decisions["suspicious"]
    consistency = (
        1.0 - 2 * min(malicious, harmless) / comparable if comparable >= 2 else None
    )
    evidence = context.evidence_context
    provenance = evidence.provenance_status if evidence is not None else "unavailable"
    coverage = count / len(expected) if expected else None
    values: dict[ConfidenceComponentName, tuple[float | None, str]] = {
        "provider_coverage": (
            coverage,
            f"{count}/{len(expected)} beklenen kaynak yanıt verdi."
            if expected else "Beklenen kaynak kümesi bilinmiyor.",
        ),
        "verdict_coverage": (
            known / count if count else None,
            f"{known}/{count} karar biliniyor." if count else "Kaynak yanıtı yok.",
        ),
        "verdict_consistency": (
            consistency,
            f"{malicious} malicious, {harmless} harmless."
            if consistency is not None else "İkiden az karşılaştırılabilir karar var.",
        ),
        "evidence_provenance": (
            _PROVENANCE[provenance],
            f"Kanıt kaynağı durumu: {provenance}." if evidence is not None
            else "Kanıt bağlamı sağlanmadı.",
        ),
        "provider_diversity": (_diversity(comparable), f"{comparable} kesin karar veren kaynak."),
    }
    total = fsum(getattr(weights, key) for key, (v, _) in values.items() if v is not None)
    components = []
    active: dict[ConfidenceComponentName, float] = {}
    for name, (value, reason) in values.items():
        weight = getattr(weights, name)
        effective = 100.0 * (weight / total) if total and value is not None else 0.0
        active[name] = effective
        components.append(ConfidenceComponent(
            name=name, value=value, weight=weight, effective_weight=effective,
            points=effective * value if value is not None else 0.0, reason=reason,
        ))

    # Aynı eksik kaynağın kapsam ve çeşitlilik üzerindeki ortak kaybını bir kez say.
    overlap = 0.0
    if count and expected and coverage is not None:
        coverage_loss = active["provider_coverage"] * (1.0 - coverage)
        diversity_loss = active["provider_diversity"] * max(
            0.0, _diversity(comparable + len(expected) - count) - _diversity(comparable)
        )
        overlap = min(coverage_loss, diversity_loss)

    raw = min(100.0, fsum([c.points for c in components] + [overlap]))
    caps = _caps(context, known, provenance)
    return ConfidenceScore(
        score=confidence_limit(raw, caps),
        components=tuple(components),
        uncapped_score=raw,
        caps_applied=caps,
        overlap_adjustment=overlap,
    )
