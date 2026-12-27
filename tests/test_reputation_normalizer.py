"""Reputation veri normalizasyonu birim testleri."""

from copy import deepcopy

import pytest

from modules.reputation.normalizer import (
    normalize_reputation_features,
)


@pytest.fixture
def features():
    return {
        "provider_count": 5,
        "malicious_count": 2,
        "suspicious_count": 1,
        "harmless_count": 1,
        "unknown_count": 1,
        "malicious_ratio": 0.50,
        "suspicious_ratio": 0.25,
        "blacklist_match_count": 2,
        "phishing_indicator_count": 3,
        "malware_indicator_count": 1,
        "has_verdict_conflict": True,
    }


def test_malicious_ratio_is_preserved(features):
    result = normalize_reputation_features(features)

    assert result["malicious_ratio"] == pytest.approx(0.50)


def test_suspicious_ratio_is_preserved(features):
    result = normalize_reputation_features(features)

    assert result["suspicious_ratio"] == pytest.approx(0.25)


def test_harmless_ratio(features):
    result = normalize_reputation_features(features)

    assert result["harmless_ratio"] == pytest.approx(0.25)


def test_unknown_ratio(features):
    result = normalize_reputation_features(features)

    assert result["unknown_ratio"] == pytest.approx(0.20)


def test_blacklist_normalization(features):
    result = normalize_reputation_features(features)

    assert result["blacklist_normalized"] == pytest.approx(2 / 3)


def test_phishing_normalization(features):
    result = normalize_reputation_features(features)

    assert result["phishing_normalized"] == pytest.approx(0.75)


def test_malware_normalization(features):
    result = normalize_reputation_features(features)

    assert result["malware_normalized"] == pytest.approx(0.50)


def test_verdict_conflict_true(features):
    result = normalize_reputation_features(features)

    assert result["verdict_conflict"] == 1.0


def test_verdict_conflict_false(features):
    features["has_verdict_conflict"] = False
    features["malicious_count"] = 0
    features["harmless_count"] = 3
    features["malicious_ratio"] = 0.0

    result = normalize_reputation_features(features)

    assert result["verdict_conflict"] == 0.0


def test_zero_indicators(features):
    features["blacklist_match_count"] = 0
    features["phishing_indicator_count"] = 0
    features["malware_indicator_count"] = 0

    result = normalize_reputation_features(features)

    assert result["blacklist_normalized"] == 0.0
    assert result["phishing_normalized"] == 0.0
    assert result["malware_normalized"] == 0.0


def test_empty_features():
    features = {
        "provider_count": 0,
        "malicious_count": 0,
        "suspicious_count": 0,
        "harmless_count": 0,
        "unknown_count": 0,
        "malicious_ratio": None,
        "suspicious_ratio": None,
        "blacklist_match_count": 0,
        "phishing_indicator_count": 0,
        "malware_indicator_count": 0,
        "has_verdict_conflict": False,
    }

    result = normalize_reputation_features(features)

    assert result["malicious_ratio"] is None
    assert result["suspicious_ratio"] is None
    assert result["harmless_ratio"] is None
    assert result["unknown_ratio"] is None
    assert result["verdict_conflict"] == 0.0


def test_only_unknown_verdicts(features):
    features.update({
        "malicious_count": 0,
        "suspicious_count": 0,
        "harmless_count": 0,
        "unknown_count": 5,
        "malicious_ratio": None,
        "suspicious_ratio": None,
        "has_verdict_conflict": False,
    })

    result = normalize_reputation_features(features)

    assert result["unknown_ratio"] == 1.0
    assert result["harmless_ratio"] is None
    assert result["malicious_ratio"] is None
    assert result["suspicious_ratio"] is None


def test_normalized_values_are_in_valid_range(features):
    result = normalize_reputation_features(features)

    for value in result.values():
        if value is not None:
            assert 0.0 <= value <= 1.0


def test_large_indicator_count(features):
    features["phishing_indicator_count"] = 10000

    result = normalize_reputation_features(features)

    assert result["phishing_normalized"] == pytest.approx(
        10000 / 10001
    )

    assert result["phishing_normalized"] < 1.0


def test_original_features_are_not_modified(features):
    original = deepcopy(features)

    normalize_reputation_features(features)

    assert features == original


def test_negative_count_is_rejected(features):
    features["malware_indicator_count"] = -1

    with pytest.raises(ValueError):
        normalize_reputation_features(features)


def test_known_verdict_ratios_sum_to_one(features):
    result = normalize_reputation_features(features)

    total = (
        result["malicious_ratio"]
        + result["suspicious_ratio"]
        + result["harmless_ratio"]
    )

    assert total == pytest.approx(1.0)


def test_inconsistent_provider_count_is_rejected(features):
    features["provider_count"] = 10

    with pytest.raises(ValueError, match="Verdict counts"):
        normalize_reputation_features(features)


def test_invalid_malicious_ratio_is_rejected(features):
    features["malicious_ratio"] = 0.90

    with pytest.raises(ValueError, match="Invalid or inconsistent ratio"):
        normalize_reputation_features(features)


def test_ratio_greater_than_one_is_rejected(features):
    features["suspicious_ratio"] = 1.5

    with pytest.raises(ValueError):
        normalize_reputation_features(features)


def test_negative_ratio_is_rejected(features):
    features["malicious_ratio"] = -0.5

    with pytest.raises(ValueError):
        normalize_reputation_features(features)


def test_float_count_is_rejected(features):
    features["phishing_indicator_count"] = 2.5

    with pytest.raises(ValueError):
        normalize_reputation_features(features)


def test_boolean_count_is_rejected(features):
    features["malware_indicator_count"] = True

    with pytest.raises(ValueError):
        normalize_reputation_features(features)


def test_invalid_conflict_type_is_rejected(features):
    features["has_verdict_conflict"] = "True"

    with pytest.raises(ValueError, match="boolean"):
        normalize_reputation_features(features)


def test_inconsistent_conflict_is_rejected(features):
    features["has_verdict_conflict"] = False

    with pytest.raises(ValueError, match="Inconsistent verdict conflict"):
        normalize_reputation_features(features)