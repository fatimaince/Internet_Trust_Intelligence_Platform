from copy import deepcopy

import pytest

from modules.domain.anomaly.models import Anomaly


def make_anomaly(**overrides):
    data = {
        "code": "TEST_ANOMALY",
        "title": "Test anomaly",
        "description": "Test description",
        "feature": "domain_length",
        "value": 100,
        "anomaly_type": "domain_structure",
        "severity": "medium",
        "score": 50.0,
    }
    data.update(overrides)
    return Anomaly(**data)


@pytest.mark.parametrize(
    "field",
    ["code", "title", "feature", "anomaly_type"],
)
@pytest.mark.parametrize("value", ["", "   ", None, 123])
def test_required_text_fields_reject_invalid_values(field, value):
    with pytest.raises(ValueError):
        make_anomaly(**{field: value})


def test_description_rejects_non_string():
    with pytest.raises(TypeError, match="description must be a string"):
        make_anomaly(description=123)


def test_severity_rejects_invalid_value():
    with pytest.raises(ValueError, match="Invalid severity"):
        make_anomaly(severity="unknown")


@pytest.mark.parametrize("score", [True, False, "50", None])
def test_score_rejects_non_numeric_values(score):
    with pytest.raises(TypeError, match="score must be numeric"):
        make_anomaly(score=score)


@pytest.mark.parametrize("score", [float("inf"), float("-inf"), float("nan")])
def test_score_rejects_non_finite_values(score):
    with pytest.raises(ValueError, match="score must be finite"):
        make_anomaly(score=score)


@pytest.mark.parametrize("score", [-1, 101])
def test_score_rejects_values_outside_allowed_range(score):
    with pytest.raises(ValueError, match="score must be between 0 and 100"):
        make_anomaly(score=score)


@pytest.mark.parametrize("evidence", [None, [], "invalid", 123])
def test_evidence_rejects_non_dictionary_values(evidence):
    with pytest.raises(TypeError, match="evidence must be a dictionary"):
        make_anomaly(evidence=evidence)


@pytest.mark.parametrize("recommendation", [123, [], {}, True])
def test_recommendation_rejects_non_string_values(recommendation):
    with pytest.raises(
        TypeError,
        match="recommendation must be a string or None",
    ):
        make_anomaly(recommendation=recommendation)


def test_recommendation_accepts_none():
    anomaly = make_anomaly(recommendation=None)
    assert anomaly.recommendation is None


def test_recommendation_accepts_string():
    anomaly = make_anomaly(recommendation="Investigate this domain")
    assert anomaly.recommendation == "Investigate this domain"


def test_detection_method_rejects_invalid_value():
    with pytest.raises(ValueError, match="Invalid detection_method"):
        make_anomaly(detection_method="unknown")


def test_evidence_is_deep_copied():
    original = {
        "dns": {
            "records": ["A", "AAAA"],
        }
    }

    anomaly = make_anomaly(evidence=original)

    original["dns"]["records"].append("TXT")

    assert anomaly.evidence == {
        "dns": {
            "records": ["A", "AAAA"],
        }
    }


def test_evidence_nested_mutation_does_not_change_original():
    original = {
        "details": {
            "values": [1, 2, 3],
        }
    }
    expected = deepcopy(original)

    anomaly = make_anomaly(evidence=original)
    anomaly.evidence["details"]["values"].append(4)

    assert original == expected


def test_to_dict_returns_independent_nested_evidence():
    anomaly = make_anomaly(
        evidence={"details": {"values": [1, 2]}},
    )

    result = anomaly.to_dict()
    result["evidence"]["details"]["values"].append(3)

    assert anomaly.evidence["details"]["values"] == [1, 2]


def test_default_values_are_preserved():
    anomaly = make_anomaly()

    assert anomaly.evidence == {}
    assert anomaly.recommendation is None
    assert anomaly.detection_method == "rule_based"


def test_zero_score_is_valid():
    anomaly = make_anomaly(score=0)
    assert anomaly.score == 0


def test_maximum_score_is_valid():
    anomaly = make_anomaly(score=100)
    assert anomaly.score == 100
