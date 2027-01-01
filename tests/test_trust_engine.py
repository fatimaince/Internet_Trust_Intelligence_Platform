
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
