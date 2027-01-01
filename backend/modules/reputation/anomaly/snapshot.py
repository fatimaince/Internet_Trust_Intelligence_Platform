"""Reputation geçmiş analiz kayıtları için snapshot modeli."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
)

from common.envelope import CollectionEnvelope, CollectionStatus

from ..cleaner import clean_reputation_raw_data
from ..evidence.evaluation import applicable, check_identity, scope_version
from ..evidence.models import ReputationEvidenceContext
from ..raw_data import Verdict
from ..targets import TargetType, parse_target


class ReputationSnapshot(BaseModel):
    """
    Belirli bir zamandaki Reputation verilerinin
    karşılaştırılabilir özetini temsil eder.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    scope_version: str | None = None
    assessment_id: UUID

    collection_id: UUID

    entity: str = Field(
        min_length=1,
        description="Analiz edilen orijinal hedef.",
    )

    target_type: TargetType

    observed_at: AwareDatetime

    collection_status: CollectionStatus

    provider_verdicts: Mapping[str, Verdict] = Field(
        default_factory=dict,
        validate_default=True,
    )

    blacklist_matches: frozenset[str] = Field(
        default_factory=frozenset,
    )

    phishing_indicators: frozenset[str] = Field(
        default_factory=frozenset,
    )

    malware_indicators: frozenset[str] = Field(
        default_factory=frozenset,
    )

    # False when a stored record's indicators cannot be read with the current key.
    indicators_known: bool = True

    @field_validator("observed_at")
    @classmethod
    def normalize_observation_time(
        cls,
        value: datetime,
    ) -> datetime:
        """Gözlem zamanını UTC formatına dönüştürür."""

        return value.astimezone(timezone.utc)

    @field_validator("provider_verdicts")
    @classmethod
    def freeze_provider_verdicts(
        cls,
        value: Mapping[str, Verdict],
    ) -> Mapping[str, Verdict]:
        return MappingProxyType(dict(value))

    @field_serializer("provider_verdicts")
    def serialize_provider_verdicts(
        self,
        value: Mapping[str, Verdict],
    ) -> dict[str, Verdict]:
        return dict(value)



def _extract_provider_verdicts(
    cleaned_data: dict[str, Any],
) -> dict[str, Verdict]:
    """Her sağlayıcının benzersiz kararını çıkarır."""

    provider_verdicts: dict[str, Verdict] = {}

    for indicator in cleaned_data["indicators"]:
        provider = indicator["provider"]
        verdict = indicator["verdict"]

        if provider is None:
            continue

        if verdict is None:
            verdict = "unknown"

        if provider in provider_verdicts:
            if provider_verdicts[provider] != verdict:
                raise ValueError(
                    f"Conflicting verdicts for provider: {provider}"
                )

            continue

        provider_verdicts[provider] = verdict

    return provider_verdicts


def snapshot_from_cleaned(
    envelope: CollectionEnvelope,
    cleaned_data: dict[str, Any],
    *,
    evidence_context: ReputationEvidenceContext | None = None,
) -> ReputationSnapshot:
    """Doğrulanmış kayıt ve temizlenmiş veriden snapshot oluşturur."""

    if envelope.module != "reputation":
        raise ValueError(
            "Snapshot requires a reputation collection record."
        )

    if "collection_id" not in envelope.model_fields_set:
        raise ValueError(
            "An existing collection_id is required."
        )

    if "collected_at" not in envelope.model_fields_set:
        raise ValueError(
            "An existing collection timestamp is required."
        )

    target = parse_target(envelope.target)

    observed_at = datetime.fromisoformat(
        envelope.collected_at.replace("Z", "+00:00")
    )

    failed = envelope.collection_status == "failed"

    if evidence_context is not None:
        check_identity(envelope, evidence_context)
    cleaned_data = applicable(cleaned_data, envelope.target, evidence_context)
    return ReputationSnapshot(
        scope_version=scope_version(evidence_context),
        assessment_id=envelope.assessment_id,
        collection_id=envelope.collection_id,
        entity=envelope.target,
        target_type=target.type,
        observed_at=observed_at,
        collection_status=envelope.collection_status,
        provider_verdicts=(
            {} if failed
            else _extract_provider_verdicts(cleaned_data)
        ),
        blacklist_matches=(
            frozenset() if failed
            else frozenset(cleaned_data["blacklist_matches"])
        ),
        phishing_indicators=(
            frozenset() if failed
            else frozenset(cleaned_data["phishing_indicators"])
        ),
        malware_indicators=(
            frozenset() if failed
            else frozenset(cleaned_data["malware_indicators"])
        ),
    )


def snapshot_from_record(
    record: dict[str, Any],
    *,
    evidence_context: ReputationEvidenceContext | None = None,
) -> ReputationSnapshot:
    """Ortak JSON kaydından snapshot oluşturur."""

    if "collection_id" not in record:
        raise ValueError(
            "An existing collection_id is required."
        )

    if "collected_at" not in record:
        raise ValueError(
            "An existing collection timestamp is required."
        )

    envelope = CollectionEnvelope.model_validate(record)

    if envelope.module != "reputation":
        raise ValueError(
            "Snapshot requires a reputation collection record."
        )

    raw_data = (
        {}
        if envelope.collection_status == "failed"
        else envelope.raw_data
    )

    cleaned_data = clean_reputation_raw_data(raw_data)

    return snapshot_from_cleaned(
        envelope,
        cleaned_data,
        evidence_context=evidence_context,
    )