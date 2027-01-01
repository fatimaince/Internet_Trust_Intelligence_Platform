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

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from app.schemas.assessment import AssessmentModuleRun
from app.services.trust_engine import calculate_trust


MODULES = ("domain", "infrastructure", "behavior", "reputation")


def make_runs(scores=(20, 10, 15, 35), confidence=80):
    assessment_id = uuid4()
    now = datetime.now(timezone.utc)

    return [
        AssessmentModuleRun(
            assessment_id=assessment_id,
            module_run_id=uuid4(),
            module=module,
            execution_status="completed",
            collection_status="success",
            data_quality="sufficient",
            started_at=now,
            completed_at=now,
            risk_score=score,
            confidence_score=confidence,
            score_model_version="1.0",
        )
        for module, score in zip(MODULES, scores)
    ]


def test_weighted_risk_and_trust():
    result = calculate_trust(make_runs())

    assert result.status == "calculated"
    assert result.risk_score == 20
    assert result.trust_score == 80
    assert result.confidence_score == 80
    assert result.score_model_version == "1.0.0"


@pytest.mark.parametrize(
    "score, expected_trust",
    [(0, 100), (100, 0), (50, 50)],
)
def test_score_boundaries(score, expected_trust):
    result = calculate_trust(make_runs((score,) * 4))

    assert result.risk_score == score
    assert result.trust_score == expected_trust


def test_missing_module():
    result = calculate_trust(make_runs()[:3])

    assert result.status == "not_assessable"
    assert result.risk_score is None
    assert result.trust_score is None


def test_missing_risk_score():
    result = calculate_trust(
        make_runs((20, 10, 15, None))
    )

    assert result.status == "not_assessable"
    assert result.risk_score is None
    assert result.trust_score is None


def test_missing_confidence():
    runs = make_runs()
    runs[2] = runs[2].model_copy(
        update={"confidence_score": None}
    )

    result = calculate_trust(runs)

    assert result.status == "calculated"
    assert result.risk_score == 20
    assert result.trust_score == 80
    assert result.confidence_score is None


def test_partial_module():
    runs = make_runs()
    runs[3] = runs[3].model_copy(
        update={
            "execution_status": "partial",
            "collection_status": "partial",
            "data_quality": "partial",
        }
    )

    result = calculate_trust(runs)

    assert result.status == "not_assessable"


def test_duplicate_module():
    runs = make_runs()
    runs[3] = runs[0]

    assert calculate_trust(runs).status == "not_assessable"


def test_foreign_assessment():
    runs = make_runs()
    runs[3] = runs[3].model_copy(
        update={"assessment_id": uuid4()}
    )

    assert calculate_trust(runs).status == "not_assessable"


def test_storage_failure_preserves_valid_risk():
    runs = make_runs()
    runs[0] = runs[0].model_copy(
        update={
            "persistence_status": "failed",
            "error_code": "storage_failed",
        }
    )

    result = calculate_trust(runs)

    assert result.status == "calculated"
    assert result.risk_score == 20


def test_module_order_does_not_change_score():
    runs = make_runs()

    assert calculate_trust(runs) == calculate_trust(
        list(reversed(runs))
    )
