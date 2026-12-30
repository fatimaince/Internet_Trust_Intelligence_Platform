"""Reputation skorları ve toplama kaydıyla ilişkileri."""

import json
from datetime import datetime, timedelta, timezone
from math import inf, nan
from uuid import UUID

import pytest
from pydantic import ValidationError


ASSESSMENT = UUID("a0000000-0000-4000-8000-000000000001")
COLLECTION = UUID("c0000000-0000-4000-8000-000000000002")
OBSERVED = datetime(2026, 12, 4, 12, 15, tzinfo=timezone(timedelta(hours=3)))
TARGET = "https://example.test/CaseSensitive"


def make_scores(risk=65, confidence=80, **overrides):
    from modules.reputation.scoring.models import (
        ConfidenceScore, ReputationScores, RiskScore,
    )

    fields = {
        "assessment_id": ASSESSMENT,
        "collection_id": COLLECTION,
        "entity": TARGET,
        "observed_at": OBSERVED,
        "collection_status": "success",
        "risk": RiskScore(score=risk),
        "confidence": ConfidenceScore(score=confidence),
    }
    return ReputationScores(**{**fields, **overrides})


@pytest.mark.parametrize("value", [0, 42.75, 100])
def test_numeric_score_boundaries_and_precision(value):
    from modules.reputation.scoring.models import ConfidenceScore, RiskScore

    assert RiskScore(score=value).score == value
    assert ConfidenceScore(score=value).score == value


@pytest.mark.parametrize("kind", ["risk", "confidence"])
@pytest.mark.parametrize("value", [-0.01, 100.01, nan, inf, -inf, True, False, "50", []])
def test_invalid_scores_are_rejected(kind, value):
    from modules.reputation.scoring.models import ConfidenceScore, RiskScore

    model = RiskScore if kind == "risk" else ConfidenceScore
    with pytest.raises(ValidationError):
        model(score=value)


def test_confidence_is_required_and_cannot_be_null():
    from modules.reputation.scoring.models import ConfidenceScore

    with pytest.raises(ValidationError):
        ConfidenceScore()
    with pytest.raises(ValidationError):
        ConfidenceScore(score=None)


@pytest.mark.parametrize(
    "risk, confidence",
    [(0, 100), (100, 100), (100, 10), (0, 10), (None, 0), (None, 30)],
)
def test_risk_and_confidence_are_preserved_independently(risk, confidence):
    scores = make_scores(risk, confidence)
    assert scores.risk.score == risk
    assert scores.confidence.score == confidence


def test_unknown_and_zero_risk_remain_distinct_in_json():
    missing = make_scores(None, 30, collection_status="partial")
    zero = make_scores(0, 30, collection_status="partial")
    assert json.loads(missing.model_dump_json())["risk"]["score"] is None
    assert json.loads(zero.model_dump_json())["risk"]["score"] == 0
    assert missing != zero


def test_failed_collection_accepts_unknown_risk_and_zero_confidence():
    scores = make_scores(None, 0, collection_status="failed")
    assert scores.collection_status == "failed"
    assert scores.risk.score is None
    assert scores.confidence.score == 0


@pytest.mark.parametrize("risk, confidence", [(0, 0), (75, 0), (None, 0.01), (75, 90)])
def test_failed_collection_rejects_other_scores(risk, confidence):
    with pytest.raises(ValidationError):
        make_scores(risk, confidence, collection_status="failed")


def test_result_preserves_metadata_and_normalizes_time_to_utc():
    scores = make_scores()
    assert scores.assessment_id == ASSESSMENT
    assert scores.collection_id == COLLECTION
    assert scores.entity == TARGET
    assert scores.collection_status == "success"
    assert scores.observed_at == OBSERVED
    assert scores.observed_at.utcoffset() == timedelta(0)
    assert scores.scoring_version == "1.0.0"
    assert type(scores).model_validate_json(scores.model_dump_json()) == scores


@pytest.mark.parametrize(
    "field, value",
    [
        ("assessment_id", "bad-uuid"),
        ("collection_id", "bad-uuid"),
        ("entity", ""),
        ("entity", "   "),
        ("collection_status", "pending"),
        ("observed_at", OBSERVED.replace(tzinfo=None)),
        ("scoring_version", ""),
        ("scoring_version", " \t "),
        ("unexpected", 1),
    ],
)
def test_invalid_result_metadata_and_extra_fields(field, value):
    with pytest.raises(ValidationError):
        make_scores(**{field: value})


def test_result_and_nested_scores_are_frozen_and_forbid_extras():
    scores = make_scores()
    with pytest.raises(ValidationError):
        scores.entity = "other.test"
    for component in (scores.risk, scores.confidence):
        with pytest.raises(ValidationError):
            component.score = 1
        with pytest.raises(ValidationError):
            type(component)(score=10, unexpected=True)


def partial_confidence_data():
    # Üç kaynaktan ikisi yanıt verdi. 85 katkı + 5 örtüşme, tavan 70.
    fields = (
        ("provider_coverage", 30, 2 / 3, 20),
        ("verdict_coverage", 25, 1, 25),
        ("verdict_consistency", 20, 1, 20),
        ("evidence_provenance", 15, 1, 15),
        ("provider_diversity", 10, 0.5, 5),
    )
    return {
        "score": 70, "uncapped_score": 90, "overlap_adjustment": 5,
        "caps_applied": ("partial_collection",),
        "components": tuple(
            dict(name=name, weight=weight, effective_weight=weight,
                 value=value, points=points, reason="Kısmi toplama")
            for name, weight, value, points in fields
        ),
    }


def test_explained_confidence_and_legacy_score_round_trip():
    from modules.reputation.scoring.models import ConfidenceScore

    explained = ConfidenceScore(**partial_confidence_data())
    assert explained.uncapped_score == 90 and explained.score == 70
    legacy = ConfidenceScore(score=80)
    assert legacy.components == () and legacy.uncapped_score is None
    for result in (explained, legacy):
        assert ConfidenceScore.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize("change", [
    {"uncapped_score": 89}, {"overlap_adjustment": 4}, {"uncapped_score": None},
], ids=["wrong-total", "wrong-overlap", "missing-total"])
def test_explained_confidence_requires_a_matching_uncapped_total(change):
    from modules.reputation.scoring.models import ConfidenceScore

    with pytest.raises(ValidationError):
        ConfidenceScore(**{**partial_confidence_data(), **change})


@pytest.mark.parametrize("value, effective, points", [
    (2 / 3, 30, 19), (None, 30, 0), (None, 0, 1),
], ids=["wrong-product", "inactive-weight", "inactive-points"])
def test_component_math_cannot_be_hidden_by_a_matching_total(value, effective, points):
    from modules.reputation.scoring.models import ConfidenceScore

    data = partial_confidence_data()
    data["components"][0].update(value=value, effective_weight=effective, points=points)
    data.update(uncapped_score=65 + points, score=65 + points,
                overlap_adjustment=0, caps_applied=())
    with pytest.raises(ValidationError):
        ConfidenceScore(**data)


def rounded_confidence_data():
    # Dört kaynaktan üç yanıt (malicious, harmless, unknown), tam provenance.
    data = partial_confidence_data()
    coverage, verdicts, consistency, _, diversity = data["components"]
    coverage.update(value=3 / 4, points=22.5)
    verdicts.update(value=2 / 3, points=50 / 3)
    consistency.update(value=0, points=0)
    diversity.update(value=1, points=10)
    data.update(overlap_adjustment=0, uncapped_score=47.5 + 50 / 3, score=64.17)
    return data


def test_confidence_tolerates_float_noise_and_rounds_only_the_final_score():
    from modules.reputation.scoring.models import ConfidenceScore

    data = partial_confidence_data()
    data["components"][0]["points"] += 1e-12
    assert ConfidenceScore(**data).score == 70

    # Ham puan 64.166..., tavan 70. Yuvarlama ile 64.17 geçerli.
    assert ConfidenceScore(**rounded_confidence_data()).score == 64.17


def test_final_score_cannot_exceed_rounded_raw_score_even_with_a_cap():
    from modules.reputation.scoring.models import ConfidenceScore

    data = rounded_confidence_data()
    data["score"] = 64.18
    with pytest.raises(ValidationError):
        ConfidenceScore(**data)


@pytest.mark.parametrize("caps, score", [
    (("partial_collection",), 70.01),
    (("partial_provenance", "partial_collection"), 75),
], ids=["single-cap", "lowest-cap"])
def test_confidence_rejects_scores_above_the_lowest_declared_cap(caps, score):
    from modules.reputation.scoring.models import ConfidenceScore

    with pytest.raises(ValidationError):
        ConfidenceScore(uncapped_score=90, caps_applied=caps, score=score)


def test_confidence_accepts_score_at_partial_provenance_cap():
    from modules.reputation.scoring.models import ConfidenceScore

    result = ConfidenceScore(uncapped_score=90, caps_applied=("partial_provenance",), score=85)
    assert result.score == 85
