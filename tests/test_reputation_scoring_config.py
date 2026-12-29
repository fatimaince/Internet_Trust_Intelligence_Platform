"""Reputation puanlama ayarlarının dış sözleşmesi."""

from importlib import import_module
from math import inf, isclose, nan

import pytest
from pydantic import ValidationError


RISK = {
    "multiple_malicious": 85,
    "malicious_verdict": 65,
    "malware": 65,
    "phishing": 60,
    "suspicious": 35,
    "blacklist": 30,
}
CONFIDENCE = {
    "provider_coverage": 30,
    "verdict_coverage": 25,
    "verdict_consistency": 20,
    "evidence_provenance": 15,
    "provider_diversity": 10,
}


def test_default_weights_and_version():
    from modules.reputation.scoring.config import (
        ConfidenceWeights, RiskWeights, ScoringConfig,
    )

    config = ScoringConfig()
    assert config.scoring_version == "1.0.0"
    assert isinstance(config.risk_weights, RiskWeights)
    assert isinstance(config.confidence_weights, ConfidenceWeights)
    assert config.risk_weights.model_dump() == RISK
    weights = config.confidence_weights.model_dump()
    assert weights == CONFIDENCE
    assert sum(weights.values()) == 100


@pytest.mark.parametrize("version", ["", " \t "])
def test_blank_config_version_is_invalid(version):
    from modules.reputation.scoring.config import ScoringConfig

    with pytest.raises(ValidationError):
        ScoringConfig(scoring_version=version)


def test_custom_weights_are_independent_and_do_not_change_defaults():
    from modules.reputation.scoring.config import (
        ConfidenceWeights, RiskWeights, ScoringConfig,
    )

    risk = RiskWeights(multiple_malicious=0, phishing=100, blacklist=80.5)
    confidence = ConfidenceWeights(
        provider_coverage=100, verdict_coverage=0, verdict_consistency=0,
        evidence_provenance=0, provider_diversity=0,
    )
    risk_only = ScoringConfig(risk_weights=risk)
    confidence_only = ScoringConfig(confidence_weights=confidence)

    assert risk_only.risk_weights.model_dump() == {
        **RISK, "multiple_malicious": 0, "phishing": 100, "blacklist": 80.5,
    }
    assert risk_only.confidence_weights.model_dump() == CONFIDENCE
    assert confidence_only.risk_weights.model_dump() == RISK
    assert confidence_only.confidence_weights == confidence
    assert ScoringConfig().risk_weights.model_dump() == RISK
    assert ScoringConfig().confidence_weights.model_dump() == CONFIDENCE


@pytest.mark.parametrize("value", [-0.01, 100.01, nan, inf, -inf, True, "65", None, []])
def test_invalid_risk_weight(value):
    from modules.reputation.scoring.config import RiskWeights

    with pytest.raises(ValidationError):
        RiskWeights(malware=value)


@pytest.mark.parametrize(
    "coverage, diversity",
    [
        (-1, 41), (41, -1), (nan, 10), (inf, 10), (-inf, 10),
        (True, 39), ("30", 10), (None, 10), ([], 10),
    ],
)
def test_invalid_confidence_weight(coverage, diversity):
    from modules.reputation.scoring.config import ConfidenceWeights

    # Dönüşümle 100'e ulaşabilen hatalı tipler de reddedilmeli.
    with pytest.raises(ValidationError):
        ConfidenceWeights(provider_coverage=coverage, provider_diversity=diversity)


def test_confidence_weight_above_100_is_invalid():
    from modules.reputation.scoring.config import ConfidenceWeights

    with pytest.raises(ValidationError):
        ConfidenceWeights(
            provider_coverage=100.0000000001, verdict_coverage=0,
            verdict_consistency=0, evidence_provenance=0, provider_diversity=0,
        )


@pytest.mark.parametrize("delta", [-1e-10, 1e-10])
def test_confidence_sum_accepts_small_decimal_error(delta):
    from modules.reputation.scoring.config import ConfidenceWeights

    values = {**CONFIDENCE, "provider_coverage": 30.25, "verdict_coverage": 24.75 + delta}
    total = sum(values.values())
    assert total != 100 and isclose(total, 100)
    weights = ConfidenceWeights(**values)
    assert isclose(sum(weights.model_dump().values()), 100)


@pytest.mark.parametrize("coverage", [29.99, 30.01])
def test_confidence_sum_rejects_real_difference(coverage):
    from modules.reputation.scoring.config import ConfidenceWeights

    with pytest.raises(ValidationError):
        ConfidenceWeights(provider_coverage=coverage)


def test_all_zero_risk_weights_are_invalid():
    from modules.reputation.scoring.config import RiskWeights

    with pytest.raises(ValidationError):
        RiskWeights(**dict.fromkeys(RISK, 0))


@pytest.mark.parametrize(
    "name, field", [
        ("RiskWeights", "malware"),
        ("ConfidenceWeights", "verdict_coverage"),
        ("ScoringConfig", "scoring_version"),
    ],
)
def test_config_models_are_frozen_and_forbid_unknown_fields(name, field):
    model = getattr(import_module("modules.reputation.scoring.config"), name)
    instance = model()
    with pytest.raises(ValidationError):
        setattr(instance, field, getattr(instance, field))
    with pytest.raises(ValidationError):
        model(unexpected=True)
