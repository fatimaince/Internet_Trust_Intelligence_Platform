"""Trust Engine v1.1: full four-module score, or a labelled provisional score."""

from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

from app.schemas.assessment import AssessmentModuleRun
from app.services.trust_engine import (
    MODEL_VERSION, MODULE_WEIGHTS, PROVISIONAL_VERSION, calculate_trust,
)

ASSESSMENT = UUID("f0000000-0000-4000-8000-000000000001")
START = datetime(2027, 1, 1, tzinfo=timezone.utc)
END = START + timedelta(seconds=5)


def run(
    module,
    risk,
    confidence,
    *,
    assessment_id=ASSESSMENT,
    status="completed",
    collection="success",
    quality="sufficient",
):
    if quality == "insufficient":
        risk = None
        confidence = None
    return AssessmentModuleRun(
        assessment_id=assessment_id,
        module_run_id=uuid4(),
        module=module,
        analysis_id=uuid4(),
        collection_ids=(uuid4(),),
        execution_status=status,
        collection_status=collection,
        persistence_status="saved",
        data_quality=quality,
        risk_score=risk,
        confidence_score=confidence,
        score_model_version=MODEL_VERSION if risk is not None else None,
        started_at=START,
        completed_at=END,
    )


def four_modules(**changes):
    runs = [
        run("domain", 20.0, 80.0),
        run("infrastructure", 40.0, 60.0),
        run("behavior", 60.0, 40.0),
        run("reputation", 80.0, 100.0),
    ]
    if changes:
        runs[2] = run("behavior", 60.0, 40.0, **changes)
    return runs


def test_all_four_sufficient_modules_use_equal_weights_and_inverse_trust():
    result = calculate_trust(four_modules())

    assert MODULE_WEIGHTS == {
        "domain": 0.25,
        "infrastructure": 0.25,
        "behavior": 0.25,
        "reputation": 0.25,
    }
    assert result.status == "calculated"
    assert result.risk_score == 50.0
    assert result.trust_score == 50.0
    assert result.confidence_score == 70.0
    assert result.score_model_version == MODEL_VERSION


PARTIAL = {"status": "partial", "collection": "partial", "quality": "partial"}
FAILED = {"status": "failed", "collection": "failed", "quality": "insufficient"}


@pytest.mark.parametrize("changes", [
    PARTIAL,
    {"status": "completed", "collection": "success", "quality": "partial"},
])
def test_partial_module_with_risk_gives_a_provisional_score(changes):
    result = calculate_trust(four_modules(**changes))

    assert result.status == "calculated"
    assert result.score_model_version == PROVISIONAL_VERSION
    # Elde dört risk de var; ağırlıklar değişmez.
    assert (result.risk_score, result.trust_score) == (50.0, 50.0)
    assert result.confidence_score == 70.0


@pytest.mark.parametrize("changes", [
    FAILED,
    {"status": "skipped", "collection": None, "quality": "insufficient"},
    {"status": "timed_out", "collection": None, "quality": "insufficient"},
    {"status": "completed", "collection": "success", "quality": "insufficient"},
])
def test_missing_module_is_left_out_and_never_counted_as_zero_risk(changes):
    result = calculate_trust(four_modules(**changes))

    assert result.status == "calculated"
    assert result.score_model_version == PROVISIONAL_VERSION
    # (20 + 40 + 80) / 3; eksik Behavior 0 sayılsaydı risk 35 olurdu.
    assert (result.risk_score, result.trust_score) == (46.67, 53.33)
    # Eksik modül güvenilirliği düşürür: (80 + 60 + 100) / 4.
    assert result.confidence_score == 60.0


def test_reputation_without_known_verdicts_gives_a_provisional_score():
    runs = four_modules()
    runs[3] = run("reputation", None, 0.0)
    result = calculate_trust(runs)

    assert result.score_model_version == PROVISIONAL_VERSION
    assert (result.risk_score, result.confidence_score) == (40.0, 45.0)


def test_fewer_than_three_usable_modules_have_no_score():
    runs = four_modules(**FAILED)
    runs[3] = run("reputation", None, 0.0)
    result = calculate_trust(runs)

    assert result.status == "not_assessable"
    assert result.risk_score is None
    assert result.trust_score is None
    assert result.confidence_score is None
    assert result.score_model_version is None


def test_provisional_confidence_is_omitted_when_a_used_module_does_not_report_it():
    runs = four_modules(**FAILED)
    runs[0] = run("domain", 20.0, None)
    result = calculate_trust(runs)

    assert result.status == "calculated"
    assert result.confidence_score is None


def test_all_four_modules_are_required_and_must_share_assessment_identity():
    runs = four_modules()
    assert calculate_trust(runs[:3]).status == "not_assessable"

    runs = four_modules()
    runs[3] = run("reputation", 80.0, 100.0, assessment_id=uuid4())
    assert calculate_trust(runs).status == "not_assessable"


def test_confidence_is_omitted_when_any_module_does_not_report_it():
    runs = four_modules()
    runs[2] = run("behavior", 60.0, None)
    result = calculate_trust(runs)

    assert result.status == "calculated"
    assert result.risk_score == 50.0
    assert result.trust_score == 50.0
    assert result.confidence_score is None


def test_zero_risk_is_valid_when_all_four_module_results_are_sufficient():
    result = calculate_trust([
        run("domain", 0.0, 100.0),
        run("infrastructure", 0.0, 100.0),
        run("behavior", 0.0, 100.0),
        run("reputation", 0.0, 100.0),
    ])
    assert result.status == "calculated"
    assert result.risk_score == 0.0
    assert result.trust_score == 100.0


def test_duplicate_or_missing_module_is_not_assessable():
    runs = [
        run("domain", 20.0, 80.0),
        run("domain", 20.0, 80.0),
        run("behavior", 60.0, 40.0),
        run("reputation", 80.0, 100.0),
    ]
    assert calculate_trust(runs).status == "not_assessable"
