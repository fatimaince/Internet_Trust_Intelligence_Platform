"""Persistence tests for the public assessment history projection."""

from datetime import datetime, timezone
from uuid import uuid4

from app.database.repositories import AssessmentRepository
from app.schemas.assessment import AssessmentDetail
from tests.fakes import FakeClient


def make_detail():
    parent = uuid4()
    started = datetime(2027, 1, 1, tzinfo=timezone.utc)
    completed = datetime(2027, 1, 1, 0, 0, 10, tzinfo=timezone.utc)
    modules = []
    for index, name in enumerate(("domain", "infrastructure", "behavior", "reputation"), start=1):
        modules.append({
            "assessment_id": parent,
            "module_run_id": uuid4(),
            "module": name,
            "execution_status": "completed",
            "collection_status": "success",
            "persistence_status": "saved" if name in ("domain", "infrastructure", "behavior") else "not_attempted",
            "data_quality": "sufficient",
            "analysis_id": uuid4() if name != "reputation" else None,
            "collection_ids": [uuid4()],
            "started_at": started,
            "completed_at": completed,
            "risk_score": 0 if name == "behavior" else None,
            "score_model_version": "1.0" if name == "behavior" else None,
        })
    return AssessmentDetail(
        assessment_id=parent,
        target_type="url",
        display_target="example.org",
        status="completed",
        started_at=started,
        completed_at=completed,
        modules=modules,
    )


def test_assessment_bundle_round_trips_without_raw_target_or_payload():
    db = FakeClient(["assessment_records", "assessment_module_runs"])
    repository = AssessmentRepository(db)
    detail = make_detail()

    repository.save(detail)
    restored = repository.get_detail(str(detail.assessment_id))

    assert restored == detail
    assert repository.list_summaries(10)[0].assessment_id == detail.assessment_id
    persisted = str(db.store)
    assert "example.org" in persisted
    assert "https://" not in persisted
    assert "raw_data" not in persisted


def test_assessment_history_is_empty_and_limit_is_bounded():
    repository = AssessmentRepository(FakeClient(["assessment_records", "assessment_module_runs"]))
    assert repository.list_summaries(20) == []
    assert repository.get_detail(str(uuid4())) is None
    for invalid in (0, 101):
        try:
            repository.list_summaries(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid history limit must be rejected")
