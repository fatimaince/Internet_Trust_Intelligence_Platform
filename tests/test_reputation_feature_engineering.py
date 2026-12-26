from copy import deepcopy

import pytest

from modules.reputation.feature_engineering import (
    extract_reputation_features,
)


@pytest.fixture
def cleaned_data():
    return {
        "indicators": [
            {
                "provider": "virustotal",
                "verdict": "malicious",
            },
            {
                "provider": "openphish",
                "verdict": "malicious",
            },
            {
                "provider": "otx",
                "verdict": "suspicious",
            },
            {
                "provider": "urlhaus",
                "verdict": "harmless",
            },
            {
                "provider": "abuseipdb",
                "verdict": "unknown",
            },
        ],
        "blacklist_matches": [
            "openphish",
            "urlhaus",
        ],
        "phishing_indicators": [
            "fake_login",
            "credential_theft",
        ],
        "malware_indicators": [
            "trojan",
        ],
    }


def test_provider_count(cleaned_data):
    result = extract_reputation_features(cleaned_data)

    assert result["provider_count"] == 5


def test_verdict_counts(cleaned_data):
    result = extract_reputation_features(cleaned_data)

    assert result["malicious_count"] == 2
    assert result["suspicious_count"] == 1
    assert result["harmless_count"] == 1
    assert result["unknown_count"] == 1


def test_malicious_ratio(cleaned_data):
    result = extract_reputation_features(cleaned_data)

    assert result["malicious_ratio"] == pytest.approx(0.50)


def test_suspicious_ratio(cleaned_data):
    result = extract_reputation_features(cleaned_data)

    assert result["suspicious_ratio"] == pytest.approx(0.25)


def test_blacklist_match_count(cleaned_data):
    result = extract_reputation_features(cleaned_data)

    assert result["blacklist_match_count"] == 2


def test_phishing_indicator_count(cleaned_data):
    result = extract_reputation_features(cleaned_data)

    assert result["phishing_indicator_count"] == 2


def test_malware_indicator_count(cleaned_data):
    result = extract_reputation_features(cleaned_data)

    assert result["malware_indicator_count"] == 1


def test_verdict_conflict(cleaned_data):
    result = extract_reputation_features(cleaned_data)

    assert result["has_verdict_conflict"] is True


def test_empty_data():
    data = {
        "indicators": [],
        "blacklist_matches": [],
        "phishing_indicators": [],
        "malware_indicators": [],
    }

    result = extract_reputation_features(data)

    assert result["provider_count"] == 0
    assert result["malicious_count"] == 0
    assert result["malicious_ratio"] is None
    assert result["suspicious_ratio"] is None
    assert result["has_verdict_conflict"] is False


def test_only_unknown_verdicts():
    data = {
        "indicators": [
            {
                "provider": "virustotal",
                "verdict": "unknown",
            }
        ],
        "blacklist_matches": [],
        "phishing_indicators": [],
        "malware_indicators": [],
    }

    result = extract_reputation_features(data)

    assert result["unknown_count"] == 1
    assert result["malicious_ratio"] is None
    assert result["suspicious_ratio"] is None


def test_original_data_is_not_modified(cleaned_data):
    original = deepcopy(cleaned_data)

    extract_reputation_features(cleaned_data)

    assert cleaned_data == original

def test_duplicate_provider_is_counted_once(cleaned_data):
    cleaned_data["indicators"].append({
        "provider": "virustotal",
        "verdict": "malicious",
    })

    result = extract_reputation_features(cleaned_data)

    assert result["provider_count"] == 5
    assert result["malicious_count"] == 2
    assert result["malicious_ratio"] == pytest.approx(0.50)


def test_missing_provider_is_ignored(cleaned_data):
    cleaned_data["indicators"].append({
        "provider": None,
        "verdict": "malicious",
    })

    result = extract_reputation_features(cleaned_data)

    assert result["provider_count"] == 5
    assert result["malicious_count"] == 2


def test_none_verdict_becomes_unknown(cleaned_data):
    cleaned_data["indicators"].append({
        "provider": "test_provider",
        "verdict": None,
    })

    result = extract_reputation_features(cleaned_data)

    assert result["provider_count"] == 6
    assert result["unknown_count"] == 2
    assert result["malicious_ratio"] == pytest.approx(0.50)


def test_conflicting_verdicts_for_same_provider(cleaned_data):
    cleaned_data["indicators"].append({
        "provider": "virustotal",
        "verdict": "harmless",
    })

    with pytest.raises(ValueError, match="Conflicting verdicts"):
        extract_reputation_features(cleaned_data)


def test_all_providers_harmless(cleaned_data):
    for indicator in cleaned_data["indicators"]:
        indicator["verdict"] = "harmless"

    result = extract_reputation_features(cleaned_data)

    assert result["harmless_count"] == 5
    assert result["malicious_count"] == 0
    assert result["malicious_ratio"] == 0.0
    assert result["suspicious_ratio"] == 0.0
    assert result["has_verdict_conflict"] is False