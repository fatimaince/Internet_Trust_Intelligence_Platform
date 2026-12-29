"""ProviderEvidence modelinin birim testleri."""

import pytest

from pydantic import ValidationError

from modules.reputation.evidence.models import (
    EvidenceObservation,
    ProviderEvidence,
)


@pytest.fixture
def observation():
    return EvidenceObservation(
        provider="openphish",
        indicator_category="phishing",
        value="https://example.com/login",
        value_type="url",
    )


@pytest.fixture
def provider_data(observation):
    return {
        "provider": "openphish",
        "verdict": "malicious",
        "threat_type": "phishing",
        "reference": "https://example.com/report",
        "observations": (observation,),
    }


def test_valid_provider_evidence(provider_data):
    evidence = ProviderEvidence(**provider_data)

    assert evidence.provider == "openphish"
    assert evidence.verdict == "malicious"
    assert evidence.threat_type == "phishing"
    assert evidence.reference == "https://example.com/report"
    assert len(evidence.observations) == 1


def test_provider_name_is_normalized(provider_data):
    provider_data["provider"] = "  OpenPhish  "

    evidence = ProviderEvidence(**provider_data)

    assert evidence.provider == "openphish"


@pytest.mark.parametrize("provider", ["", "   "])
def test_empty_provider_is_rejected(
    provider_data,
    provider,
):
    provider_data["provider"] = provider

    with pytest.raises(ValidationError):
        ProviderEvidence(**provider_data)


@pytest.mark.parametrize(
    "verdict",
    [
        "malicious",
        "suspicious",
        "harmless",
        "unknown",
    ],
)
def test_supported_verdicts(verdict):
    evidence = ProviderEvidence(
        provider="virustotal",
        verdict=verdict,
    )

    assert evidence.verdict == verdict


def test_invalid_verdict_is_rejected(provider_data):
    provider_data["verdict"] = "invalid"

    with pytest.raises(ValidationError):
        ProviderEvidence(**provider_data)


def test_optional_fields_have_defaults():
    evidence = ProviderEvidence(
        provider="virustotal",
        verdict="unknown",
    )

    assert evidence.threat_type is None
    assert evidence.reference is None
    assert evidence.observations == ()


def test_observation_provider_mismatch_is_rejected(
    provider_data,
):
    provider_data["provider"] = "virustotal"

    with pytest.raises(ValidationError):
        ProviderEvidence(**provider_data)


def test_duplicate_observations_are_rejected(
    provider_data,
    observation,
):
    provider_data["observations"] = (
        observation,
        observation,
    )

    with pytest.raises(ValidationError):
        ProviderEvidence(**provider_data)


def test_multiple_distinct_observations_are_accepted(
    provider_data,
    observation,
):
    second = EvidenceObservation(
        provider="openphish",
        indicator_category="phishing",
        value="https://example.com/account",
        value_type="url",
    )

    provider_data["observations"] = (
        observation,
        second,
    )

    evidence = ProviderEvidence(**provider_data)

    assert evidence.observations == (
        observation,
        second,
    )


def test_observations_are_stored_as_tuple(
    provider_data,
    observation,
):
    provider_data["observations"] = [observation]

    evidence = ProviderEvidence(**provider_data)

    assert isinstance(evidence.observations, tuple)


def test_provider_evidence_is_immutable(provider_data):
    evidence = ProviderEvidence(**provider_data)

    with pytest.raises(ValidationError):
        evidence.verdict = "harmless"


def test_observations_cannot_be_modified(provider_data):
    evidence = ProviderEvidence(**provider_data)

    with pytest.raises(TypeError):
        evidence.observations[0] = evidence.observations[0]


def test_extra_field_is_rejected(provider_data):
    provider_data["unexpected_field"] = "unexpected"

    with pytest.raises(ValidationError):
        ProviderEvidence(**provider_data)


def test_provider_evidence_json_round_trip(provider_data):
    evidence = ProviderEvidence(**provider_data)

    serialized = evidence.model_dump_json()

    restored = ProviderEvidence.model_validate_json(
        serialized
    )

    assert restored == evidence
    assert isinstance(restored.observations, tuple)
    assert isinstance(
        restored.observations[0],
        EvidenceObservation,
    )




def test_missing_verdict_is_rejected(provider_data):
    """Verdict alanı zorunlu olmalıdır."""

    del provider_data["verdict"]

    with pytest.raises(ValidationError) as exc_info:
        ProviderEvidence(**provider_data)

    assert exc_info.value.errors()[0]["loc"] == ("verdict",)
    assert exc_info.value.errors()[0]["type"] == "missing"


def test_none_verdict_is_rejected(provider_data):
    """None değeri geçerli bir güvenlik kararı değildir."""

    provider_data["verdict"] = None

    with pytest.raises(ValidationError) as exc_info:
        ProviderEvidence(**provider_data)

    assert exc_info.value.errors()[0]["loc"] == ("verdict",)


def test_equal_observations_are_rejected(
    provider_data,
    observation,
):
    """Farklı nesneler aynı içeriğe sahipse tekrar sayılır."""

    duplicate = EvidenceObservation(
        provider="  OpenPhish  ",
        indicator_category="phishing",
        value="https://example.com/login",
        value_type="url",
    )

    assert observation is not duplicate
    assert observation == duplicate

    provider_data["observations"] = (
        observation,
        duplicate,
    )

    with pytest.raises(
        ValidationError,
        match="Duplicate evidence observations",
    ):
        ProviderEvidence(**provider_data)


def test_case_sensitive_url_paths_are_preserved(
    provider_data,
    observation,
):
    """URL yollarındaki harf farklılıkları korunmalıdır."""

    second = EvidenceObservation(
        provider="openphish",
        indicator_category="phishing",
        value="https://example.com/Login",
        value_type="url",
    )

    provider_data["observations"] = (
        observation,
        second,
    )

    evidence = ProviderEvidence(**provider_data)

    assert len(evidence.observations) == 2

    assert evidence.observations[0].value == (
        "https://example.com/login"
    )

    assert evidence.observations[1].value == (
        "https://example.com/Login"
    )