from datetime import datetime, timezone
from uuid import uuid4

from fastapi import Response
from pydantic import SecretStr

from app.api import assessments
from app.core.config import Settings
from app.schemas.assessment import (
    AssessmentCreateRequest,
    AssessmentDetail,
    AssessmentModuleRun,
    TrustSummary,
)
from tests.fakes import FakeClient


def _detail():
    assessment_id = uuid4()
    now = datetime.now(timezone.utc)
    modules = []
    for name in ("domain", "infrastructure", "behavior", "reputation"):
        modules.append(AssessmentModuleRun(
            assessment_id=assessment_id,
            module_run_id=uuid4(),
            module=name,
            analysis_id=uuid4(),
            started_at=now,
            completed_at=now,
            execution_status="completed",
            collection_status="success",
            persistence_status="saved",
            data_quality="sufficient",
            risk_score=0.0,
            confidence_score=95.0,
            score_model_version="1.0",
        ))
    return AssessmentDetail(
        assessment_id=assessment_id,
        target_type="domain",
        display_target="example.com",
        status="completed",
        started_at=now,
        completed_at=now,
        trust=TrustSummary(
            status="calculated",
            risk_score=0.0,
            trust_score=100.0,
            confidence_score=95.0,
            score_model_version="1.0.0",
        ),
        modules=tuple(modules),
    )


def test_assessment_returns_live_module_results_when_snapshot_save_fails(monkeypatch):
    client = FakeClient(["assessment_reservations"])
    detail = _detail()
    monkeypatch.setattr(assessments, "execute_assessment", lambda host, target, settings: detail)

    def fail_save(self, detail, reservation_id=None):
        raise RuntimeError("simulated snapshot write failure")

    monkeypatch.setattr(assessments.AssessmentRepository, "save", fail_save)

    response = assessments.create_assessment(
        body=AssessmentCreateRequest(target=SecretStr("example.com")),
        response=Response(),
        settings=Settings(),
        client=client,
    )

    assert response.error_code == "storage_failed"
    assert response.trust.trust_score == 100.0
    assert {run.module for run in response.modules} == {
        "domain", "infrastructure", "behavior", "reputation"
    }
    assert client.store["assessment_reservations"] == []
