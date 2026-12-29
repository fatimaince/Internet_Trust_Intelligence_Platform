"""Reputation kanıt modellerinin birim testleri."""

import pytest

from pydantic import ValidationError

from modules.reputation.evidence.models import (
    EvidenceObservation,
)


@pytest.fixture
def observation_data():
    return {
        "provider": "openphish",
        "indicator_category": "phishing",
        "value": "https://example.com/login",
        "value_type": "url",
    }


def test_valid_evidence_observation(observation_data):
    observation = EvidenceObservation(**observation_data)

    assert observation.provider == "openphish"
    assert observation.indicator_category == "phishing"
    assert observation.value == "https://example.com/login"
    assert observation.value_type == "url"


def test_provider_name_normalization(observation_data):
    observation_data["provider"] = " OpenPhish "

    observation = EvidenceObservation(**observation_data)

    assert observation.provider == "openphish"


def test_empty_provider_is_rejected(observation_data):
    observation_data["provider"] = ""

    with pytest.raises(ValidationError):
        EvidenceObservation(**observation_data)


def test_whitespace_provider_is_rejected(observation_data):
    observation_data["provider"] = "   "

    with pytest.raises(ValidationError):
        EvidenceObservation(**observation_data)


def test_empty_value_is_rejected(observation_data):
    observation_data["value"] = ""

    with pytest.raises(ValidationError):
        EvidenceObservation(**observation_data)


def test_whitespace_value_is_rejected(observation_data):
    observation_data["value"] = "   "

    with pytest.raises(ValidationError):
        EvidenceObservation(**observation_data)


def test_value_whitespace_is_removed(observation_data):
    observation_data["value"] = "  https://example.com/login  "

    observation = EvidenceObservation(**observation_data)

    assert observation.value == "https://example.com/login"


def test_url_path_case_is_preserved(observation_data):
    observation_data["value"] = "https://example.com/LoginPage"

    observation = EvidenceObservation(**observation_data)

    assert observation.value == "https://example.com/LoginPage"


def test_invalid_indicator_category(observation_data):
    observation_data["indicator_category"] = "invalid"

    with pytest.raises(ValidationError):
        EvidenceObservation(**observation_data)


def test_invalid_value_type(observation_data):
    observation_data["value_type"] = "invalid"

    with pytest.raises(ValidationError):
        EvidenceObservation(**observation_data)


def test_extra_field_is_rejected(observation_data):
    observation_data["unexpected_field"] = "unexpected"

    with pytest.raises(ValidationError):
        EvidenceObservation(**observation_data)


def test_observation_is_immutable(observation_data):
    observation = EvidenceObservation(**observation_data)

    with pytest.raises(ValidationError):
        observation.provider = "virustotal"


def test_observation_json_round_trip(observation_data):
    observation = EvidenceObservation(**observation_data)

    serialized = observation.model_dump_json()

    restored = EvidenceObservation.model_validate_json(
        serialized
    )

    assert restored == observation


def test_malware_family_observation():
    observation = EvidenceObservation(
        provider="alienvault_otx",
        indicator_category="malware",
        value="ExampleMalwareFamily",
        value_type="malware_family",
    )

    assert observation.value_type == "malware_family"
    assert observation.value == "ExampleMalwareFamily"


def test_phishing_pulse_observation():
    observation = EvidenceObservation(
        provider="alienvault_otx",
        indicator_category="phishing",
        value="Phishing Campaign A",
        value_type="pulse_name",
    )

    assert observation.value_type == "pulse_name"


def test_blacklist_observation():
    observation = EvidenceObservation(
        provider="urlhaus",
        indicator_category="blacklist",
        value="urlhaus",
        value_type="blacklist_name",
    )

    assert observation.indicator_category == "blacklist"


def test_virustotal_target_observation():
    observation = EvidenceObservation(
        provider="virustotal",
        indicator_category="malware",
        value="example.com",
        value_type="target",
    )

    assert observation.value_type == "target"


def test_provider_match_observation():
    observation = EvidenceObservation(
        provider="abuseipdb",
        indicator_category="blacklist",
        value="abuseipdb",
        value_type="provider_match",
    )

    assert observation.value_type == "provider_match"


@pytest.mark.parametrize(
    "category, value_type",
    [
        ("phishing", "malware_family"),
        ("phishing", "blacklist_name"),
        ("phishing", "provider_match"),
        ("malware", "pulse_name"),
        ("malware", "blacklist_name"),
        ("malware", "provider_match"),
        ("blacklist", "url"),
        ("blacklist", "target"),
        ("blacklist", "pulse_name"),
        ("blacklist", "malware_family"),
    ],
)
def test_incompatible_category_and_value_type(
    category,
    value_type,
):
    with pytest.raises(ValidationError):
        EvidenceObservation(
            provider="test_provider",
            indicator_category=category,
            value="example",
            value_type=value_type,
        )


def test_phishing_target_is_accepted():
    observation = EvidenceObservation(
        provider="virustotal",
        indicator_category="phishing",
        value="example.com",
        value_type="target",
    )

    assert observation.value_type == "target"


def test_malware_url_is_accepted():
    observation = EvidenceObservation(
        provider="urlhaus",
        indicator_category="malware",
        value="https://example.com/download",
        value_type="url",
    )

    assert observation.value_type == "url"