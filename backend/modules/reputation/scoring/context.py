"""Mevcut kayıt ve isteğe bağlı kanıttan puanlama girdisi oluşturur."""

from collections.abc import Sequence
from datetime import datetime
from typing import Any
from uuid import UUID

from common.envelope import CollectionEnvelope
from ..cleaner import clean_reputation_raw_data
from ..evidence.models import ReputationEvidenceContext
from ..feature_engineering import extract_features_from_cleaned
from ..raw_data import ReputationRawData, Verdict
from .models import ReputationScoringContext


def _names(values: Sequence[str]) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence):
        raise ValueError("Provider adları bir dizi olarak verilmeli.")
    names: dict[str, None] = {}
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Geçersiz provider adı.")
        names[value.strip().lower()] = None
    return tuple(names)


def _text(value: str | None, *, lower: bool = False) -> str | None:
    value = (value or "").strip()
    return (value.lower() if lower else value) or None


def _check_providers(
    raw: ReputationRawData,
    evidence: ReputationEvidenceContext | None,
) -> tuple[dict[str, Verdict], bool]:
    """Eksik alanları çelişki saymadan dolu değerlerin tümünü karşılaştır."""
    providers = {p.provider: p for p in evidence.providers} if evidence else {}
    verdicts: dict[str, Verdict] = {}
    metadata: dict[tuple[str, str], str] = {}
    incomplete = False
    for item in raw.indicators:
        name = _text(item.provider, lower=True)
        if name is None:
            incomplete = True
            continue
        verdict: Verdict = item.verdict if item.verdict is not None else "unknown"
        if verdicts.setdefault(name, verdict) != verdict:
            raise ValueError(f"Conflicting verdicts for provider: {name}")
        provider = providers.get(name)
        if provider is None:
            incomplete = True
        elif provider.verdict != verdict:
            raise ValueError(f"Verdict mismatch for provider: {name}")

        for field in ("threat_type", "reference"):
            lower = field == "threat_type"
            value = _text(getattr(item, field), lower=lower)
            key = (name, field)
            if value is not None and metadata.setdefault(key, value) != value:
                raise ValueError(f"Conflicting {field} for provider: {name}")
            if provider is None:
                continue
            other = _text(getattr(provider, field), lower=lower)
            if value != other:
                if value is not None and other is not None:
                    raise ValueError(f"{field} mismatch for provider: {name}")
                incomplete = True

    return verdicts, incomplete or providers.keys() != verdicts.keys()


def _validated_evidence(
    context: ReputationScoringContext,
    evidence: ReputationEvidenceContext | None,
    incomplete: bool,
) -> ReputationEvidenceContext | None:
    if evidence is None:
        return None
    if not isinstance(evidence, ReputationEvidenceContext):
        raise ValueError("Invalid evidence_context")
    for field in (
        "assessment_id", "collection_id", "entity", "collection_status", "observed_at"
    ):
        if getattr(context, field) != getattr(evidence, field):
            raise ValueError(f"Evidence {field} mismatch")

    remaining = {
        "blacklist": set(context.blacklist_matches),
        "phishing": set(context.phishing_indicators),
        "malware": set(context.malware_indicators),
    }
    allowed = {category: values.copy() for category, values in remaining.items()}
    names = {provider.provider for provider in evidence.providers}
    if not names.issubset(context.sources):
        raise ValueError("Evidence provider outside collection sources")
    for provider in evidence.providers:
        for obs in provider.observations:
            category = obs.indicator_category
            value = obs.value.strip()
            if category == "blacklist":
                value = value.lower()
            if value not in allowed[category]:
                raise ValueError(f"Evidence indicator mismatch: {category}")
            remaining[category].discard(value)

    if evidence.provenance_status == "complete" and (
        incomplete or names != set(context.sources) or any(remaining.values())
    ):
        # Tek taraflı eksiklikte kanıtları koru, tam kaynak ilişkisi iddia etme.
        return ReputationEvidenceContext.model_validate({
            **evidence.model_dump(), "provenance_status": "partial",
        })
    return evidence


def build_scoring_context(
    record: dict[str, Any],
    *,
    evidence_context: ReputationEvidenceContext | None = None,
    expected_providers: Sequence[str] | None = None,
) -> ReputationScoringContext:
    """Kapsam bilinmiyorsa sources üzerinden beklenen kaynakları türetme."""
    if not isinstance(record, dict):
        raise ValueError("Collection record must be a dictionary")
    for field in ("assessment_id", "collection_id", "collected_at"):
        if field not in record:
            raise ValueError(f"Missing {field}")
    envelope = CollectionEnvelope.model_validate(record)
    if envelope.module != "reputation":
        raise ValueError("Expected reputation module")
    if evidence_context is not None and not isinstance(
        evidence_context, ReputationEvidenceContext
    ):
        raise ValueError("Invalid evidence_context")

    sources = _names(envelope.sources)
    expected = None if expected_providers is None else _names(expected_providers)
    if expected == ():
        raise ValueError("expected_providers cannot be empty")

    data = {} if envelope.collection_status == "failed" else envelope.raw_data
    raw = ReputationRawData.model_validate(data)
    verdicts, incomplete = _check_providers(raw, evidence_context)
    # Eski kayıtlarda boş sources, kapsamın bilinmediği anlamına gelir.
    if sources and set(verdicts).difference(sources):
        raise ValueError("Raw provider outside collection sources")
    if expected is not None and (set(sources) | set(verdicts)) - set(expected):
        raise ValueError("Unexpected provider outside expected_providers")

    cleaned = clean_reputation_raw_data(data)
    context = ReputationScoringContext(
        assessment_id=UUID(envelope.assessment_id),
        collection_id=UUID(envelope.collection_id),
        entity=envelope.target,
        observed_at=datetime.fromisoformat(envelope.collected_at.replace("Z", "+00:00")),
        collection_status=envelope.collection_status,
        sources=sources,
        expected_providers=expected,
        provider_verdicts=verdicts,
        blacklist_matches=frozenset(cleaned["blacklist_matches"]),
        phishing_indicators=frozenset(cleaned["phishing_indicators"]),
        malware_indicators=frozenset(cleaned["malware_indicators"]),
        features=extract_features_from_cleaned(cleaned),
    )
    checked = _validated_evidence(context, evidence_context, incomplete)
    return context.model_copy(update={"evidence_context": checked})
