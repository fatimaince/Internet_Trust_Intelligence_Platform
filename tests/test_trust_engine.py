"""Known-input and missing-data behavior for the shared Trust Engine."""

from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

from app.schemas.assessment import AssessmentModuleRun
from app.services.trust_engine import (
    MODULE_WEIGHTS, TRUST_SCORE_MODEL_VERSION, calculate_trust_summary,
)

ASSESSMENT = UUID("f0000000-0000-4000-8000-000000000001")
START = datetime(2027, 1, 1, tzinfo=timezone.utc)
END = START + timedelta(seconds=5)


def run(
    module,
    risk,
    confidence,
    *,
    status="completed",
    collection="success",
    quality="sufficient",
):
    return AssessmentModuleRun(
        assessment_id=ASSESSMENT,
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
        score_model_version="1.0.0" if risk is not None else None,
        started_at=START,
        completed_at=END,
    )


def test_all_four_modules_use_equal_weight_risk_and_inverse_trust():
    runs = [
        run("domain", 20.0, 80.0),
        run("infrastructure", 40.0, 60.0),
        run("behavior", 60.0, None),
        run("reputation", 80.0, 100.0),
    ]

    result = calculate_trust_summary(runs)

    assert MODULE_WEIGHTS == {
        "domain": 0.25, "infrastructure": 0.25,
        "behavior": 0.25, "reputation": 0.25,
    }
    assert result.status == "calculated"
    assert result.risk_score == 50.0
    assert result.trust_score == 50.0
    # Behavior does not report confidence, so its 25% share is not fabricated.
    assert result.confidence_score == 60.0
    assert result.score_model_version == TRUST_SCORE_MODEL_VERSION


def test_unavailable_modules_are_not_treated_as_zero_risk():
    runs = [
        run("domain", 60.0, 80.0),
        run("infrastructure", None, None, status="failed", collection="failed", quality="insufficient"),
        run("behavior", None, None, status="skipped", quality="insufficient"),
        run("reputation", 20.0, 60.0, status="partial", collection="partial", quality="partial"),
    ]

    result = calculate_trust_summary(runs)

    assert result.status == "calculated"
    assert result.risk_score == 40.0
    assert result.trust_score == 60.0
    assert result.confidence_score == 35.0


@pytest.mark.parametrize("runs", [
    [],
    [run("domain", None, None, quality="insufficient")],
    [run("domain", None, 0.0, status="failed", collection="failed", quality="insufficient")],
    [run("domain", None, None, status="skipped", quality="insufficient")],
    [run("domain", None, 0.0, status="failed", collection="failed", quality="insufficient")],
])
def test_no_assessable_risk_produces_no_trust_score(runs):
    result = calculate_trust_summary(runs)
    assert result.status == "not_assessable"
    assert result.risk_score is None
    assert result.trust_score is None
    assert result.confidence_score is None
    assert result.score_model_version is None


def test_zero_risk_is_valid_only_when_module_result_is_assessable():
    result = calculate_trust_summary([run("behavior", 0.0, None)])
    assert result.status == "calculated"
    assert result.risk_score == 0.0
    assert result.trust_score == 100.0
    assert result.confidence_score is None


def test_duplicate_module_inputs_are_rejected():
    first = run("domain", 10.0, 90.0)
    second = run("domain", 20.0, 80.0)
    with pytest.raises(ValueError, match="Duplicate trust input"):
        calculate_trust_summary([first, second])


def test_module_confidence_is_never_replaced_by_a_made_up_default():
    result = calculate_trust_summary([
        run("behavior", 40.0, None),
    ])
    assert result.status == "calculated"
    assert result.risk_score == 40.0
    assert result.confidence_score is None
