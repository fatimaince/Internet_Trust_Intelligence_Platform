"""ReputationEvidenceContext modelinin birim testleri."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from pydantic import ValidationError

from modules.reputation.evidence.models import (
    EvidenceObservation,
    ProviderEvidence,
    ReputationEvidenceContext,
)


@pytest.fixture
def provider_evidence():
    observation = EvidenceObservation(
        provider="openphish",
        indicator_category="phishing",
        value="https://example.com/login",
        value_type="url",
    )

    return ProviderEvidence(
        provider="openphish",
        verdict="malicious",
        threat_type="phishing",
        observations=(observation,),
    )


@pytest.fixture
def context_data(provider_evidence):
    return {
        "assessment_id": uuid4(),
        "collection_id": uuid4(),
        "entity": "https://example.com/login",
        "observed_at": datetime(
            2026, 12, 20, 12, 0, 0,
            tzinfo=timezone.utc,
        ),
        "collection_status": "success",
        "provenance_status": "complete",
        "providers": (provider_evidence,),
    }


def test_valid_evidence_context(context_data):
    context = ReputationEvidenceContext(**context_data)

    assert context.entity == "https://example.com/login"
    assert context.collection_status == "success"
    assert context.provenance_status == "complete"
    assert len(context.providers) == 1


def test_context_preserves_assessment_id(context_data):
    context = ReputationEvidenceContext(**context_data)

    assert context.assessment_id == context_data["assessment_id"]


def test_context_preserves_collection_id(context_data):
    context = ReputationEvidenceContext(**context_data)

    assert context.collection_id == context_data["collection_id"]


def test_context_preserves_observation_time(context_data):
    context = ReputationEvidenceContext(**context_data)

    assert context.observed_at == context_data["observed_at"]


def test_context_normalizes_time_to_utc(context_data):
    context_data["observed_at"] = datetime(
        2026, 12, 20, 15, 0, 0,
        tzinfo=timezone(timedelta(hours=3)),
    )

    context = ReputationEvidenceContext(**context_data)

    assert context.observed_at.utcoffset() == timedelta(0)

    assert context.observed_at == datetime(
        2026, 12, 20, 12, 0, 0,
        tzinfo=timezone.utc,
    )


def test_naive_datetime_is_rejected(context_data):
    context_data["observed_at"] = datetime(
        2026, 12, 20, 12, 0, 0
    )

    with pytest.raises(ValidationError):
        ReputationEvidenceContext(**context_data)


@pytest.mark.parametrize(
    "field",
    [
        "assessment_id",
        "collection_id",
        "observed_at",
    ],
)
def test_missing_required_metadata_is_rejected(
    context_data,
    field,
):
    del context_data[field]

    with pytest.raises(ValidationError):
        ReputationEvidenceContext(**context_data)


@pytest.mark.parametrize(
    "field",
    ["assessment_id", "collection_id"],
)
def test_invalid_uuid_is_rejected(
    context_data,
    field,
):
    context_data[field] = "invalid-uuid"

    with pytest.raises(ValidationError):
        ReputationEvidenceContext(**context_data)


@pytest.mark.parametrize("entity", ["", "   "])
def test_empty_entity_is_rejected(
    context_data,
    entity,
):
    context_data["entity"] = entity

    with pytest.raises(ValidationError):
        ReputationEvidenceContext(**context_data)


def test_invalid_collection_status_is_rejected(
    context_data,
):
    context_data["collection_status"] = "invalid"

    with pytest.raises(ValidationError):
        ReputationEvidenceContext(**context_data)


def test_invalid_provenance_status_is_rejected(
    context_data,
):
    context_data["provenance_status"] = "invalid"

    with pytest.raises(ValidationError):
        ReputationEvidenceContext(**context_data)


def test_partial_collection_preserves_evidence(
    context_data,
    provider_evidence,
):
    context_data["collection_status"] = "partial"
    context_data["provenance_status"] = "partial"

    context = ReputationEvidenceContext(**context_data)

    assert context.collection_status == "partial"
    assert context.providers == (provider_evidence,)


def test_failed_collection_without_evidence(context_data):
    context_data["collection_status"] = "failed"
    context_data["provenance_status"] = "unavailable"
    context_data["providers"] = ()

    context = ReputationEvidenceContext(**context_data)

    assert context.providers == ()
    assert context.collection_status == "failed"


def test_failed_collection_with_evidence_is_rejected(
    context_data,
):
    context_data["collection_status"] = "failed"

    with pytest.raises(ValidationError):
        ReputationEvidenceContext(**context_data)


def test_unavailable_provenance_without_providers(
    context_data,
):
    context_data["provenance_status"] = "unavailable"
    context_data["providers"] = ()

    context = ReputationEvidenceContext(**context_data)

    assert context.collection_status == "success"
    assert context.provenance_status == "unavailable"
    assert context.providers == ()


def test_unavailable_provenance_with_providers_is_rejected(
    context_data,
):
    context_data["provenance_status"] = "unavailable"

    with pytest.raises(ValidationError):
        ReputationEvidenceContext(**context_data)


@pytest.mark.parametrize(
    "collection_status, provenance_status, has_provider",
    [
        ("success", "partial", True),
        ("partial", "complete", True),
        ("partial", "unavailable", False),
    ],
)
def test_valid_status_combinations_preserve_evidence(
    context_data,
    provider_evidence,
    collection_status,
    provenance_status,
    has_provider,
):
    providers = (provider_evidence,) if has_provider else ()
    context_data.update(
        collection_status=collection_status,
        provenance_status=provenance_status,
        providers=providers,
    )

    context = ReputationEvidenceContext(**context_data)

    assert context.collection_status == collection_status
    assert context.provenance_status == provenance_status
    assert context.providers == providers


@pytest.mark.parametrize("collection_status", ["success", "partial"])
@pytest.mark.parametrize("provenance_status", ["complete", "partial"])
def test_complete_or_partial_provenance_requires_provider(
    context_data,
    collection_status,
    provenance_status,
):
    context_data.update(
        collection_status=collection_status,
        provenance_status=provenance_status,
        providers=(),
    )

    with pytest.raises(
        ValidationError,
        match="Complete or partial provenance requires at least one provider",
    ):
        ReputationEvidenceContext(**context_data)


@pytest.mark.parametrize("provenance_status", ["complete", "partial"])
def test_failed_collection_requires_unavailable_provenance(
    context_data,
    provenance_status,
):
    context_data.update(
        collection_status="failed",
        provenance_status=provenance_status,
        providers=(),
    )

    with pytest.raises(
        ValidationError,
        match="Failed collections require unavailable provenance",
    ):
        ReputationEvidenceContext(**context_data)


@pytest.mark.parametrize("provenance_status", ["partial", "unavailable"])
def test_failed_collection_rejects_provider_evidence(
    context_data,
    provenance_status,
):
    context_data["collection_status"] = "failed"
    context_data["provenance_status"] = provenance_status

    with pytest.raises(
        ValidationError,
        match="Failed collections cannot contain provider evidence",
    ):
        ReputationEvidenceContext(**context_data)


def test_partial_collection_with_unavailable_provenance_rejects_providers(
    context_data,
):
    context_data["collection_status"] = "partial"
    context_data["provenance_status"] = "unavailable"

    with pytest.raises(
        ValidationError,
        match="Unavailable provenance cannot contain provider evidence",
    ):
        ReputationEvidenceContext(**context_data)


def test_duplicate_provider_is_rejected(
    context_data,
    provider_evidence,
):
    context_data["providers"] = (
        provider_evidence,
        provider_evidence,
    )

    with pytest.raises(ValidationError):
        ReputationEvidenceContext(**context_data)


def test_duplicate_provider_with_different_verdict_is_rejected(
    context_data,
    provider_evidence,
):
    second = ProviderEvidence(
        provider="OpenPhish",
        verdict="harmless",
    )

    context_data["providers"] = (
        provider_evidence,
        second,
    )

    with pytest.raises(ValidationError):
        ReputationEvidenceContext(**context_data)


def test_multiple_providers_are_accepted(
    context_data,
    provider_evidence,
):
    second = ProviderEvidence(
        provider="virustotal",
        verdict="suspicious",
    )

    context_data["providers"] = (
        provider_evidence,
        second,
    )

    context = ReputationEvidenceContext(**context_data)

    assert len(context.providers) == 2
    assert context.providers[0].provider == "openphish"
    assert context.providers[1].provider == "virustotal"


def test_providers_are_stored_as_tuple(
    context_data,
    provider_evidence,
):
    context_data["providers"] = [provider_evidence]

    context = ReputationEvidenceContext(**context_data)

    assert isinstance(context.providers, tuple)


def test_context_is_immutable(context_data):
    context = ReputationEvidenceContext(**context_data)

    with pytest.raises(ValidationError):
        context.entity = "another-example.com"


def test_extra_field_is_rejected(context_data):
    context_data["unexpected_field"] = "unexpected"

    with pytest.raises(ValidationError):
        ReputationEvidenceContext(**context_data)


def test_context_json_round_trip(context_data):
    context = ReputationEvidenceContext(**context_data)

    serialized = context.model_dump_json()

    restored = ReputationEvidenceContext.model_validate_json(
        serialized
    )

    assert restored == context

    assert isinstance(
        restored.providers[0],
        ProviderEvidence,
    )

    assert isinstance(
        restored.providers[0].observations[0],
        EvidenceObservation,
    )
