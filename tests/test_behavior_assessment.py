"""Behavior assessment integration with in-memory storage and no HTTP traffic."""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest

from app.database.behavior_repository import BehaviorRecordConflict, BehaviorResultRepository
from app.schemas.assessment import AssessmentDetail, AssessmentModuleRun
from app.services import behavior_analysis, behavior_assessment, behavior_execution
from app.services.behavior_assessment import build_behavior_module_run, execute_behavior_assessment
from common.envelope import CollectionEnvelope, empty_raw_data
from tests.fakes import FakeClient

TARGET = "https://example.test/private-path?token=private-query#private-fragment"


@pytest.fixture
def pipeline(monkeypatch):
    db = FakeClient(["behavior_results", "evidence_sources"])
    db.store["evidence_sources"].append({"id": str(uuid4()), "code": "http_observation"})
    raw = empty_raw_data("behavior")
    raw.update(
        status_code=200, https_enabled=True, content_type="text/plain",
        security_headers={"hsts": "max-age=3600", "csp": None},
    )
    assessment_id = uuid4()
    envelope = CollectionEnvelope(
        module="behavior", target=TARGET, assessment_id=str(assessment_id),
        sources=["http_observation"], collection_status="success", raw_data=raw,
    )
    collector = Mock(side_effect=lambda *args, **kwargs: envelope.model_dump())
    monkeypatch.setattr(behavior_analysis, "collect", collector)
    client = Mock(return_value=db)
    monkeypatch.setattr(behavior_execution, "get_supabase", client)
    return SimpleNamespace(
        assessment_id=assessment_id, envelope=envelope, collect=collector,
        client=client, rows=db.store["behavior_results"],
    )


@pytest.mark.parametrize("hsts, score", [("max-age=3600", 0), (None, 10)])
def test_single_execution_and_shared_assessment(pipeline, hsts, score):
    pipeline.envelope.raw_data["security_headers"]["hsts"] = hsts
    parent, run_id = pipeline.assessment_id, uuid4()
    start = datetime.now(timezone.utc)
    run = execute_behavior_assessment(TARGET, assessment_id=str(parent), module_run_id=str(run_id))
    pipeline.collect.assert_called_once_with(TARGET, assessment_id=str(parent))
    pipeline.client.assert_called_once_with()
    row, = pipeline.rows
    assert row["findings_snapshot"] and row["source_id"]
    assert run.assessment_id == parent and run.module_run_id == run_id
    assert run.module == "behavior"
    assert run.analysis_id == UUID(row["analysis_id"])
    assert run.collection_ids == (UUID(pipeline.envelope.collection_id),)
    assert run.finding_ids == run.evidence_ids == ()
    assert run.execution_status == "completed" and run.collection_status == "success"
    assert run.persistence_status == "saved" and run.data_quality == "sufficient"
    assert run.risk_score == row["risk_score"] == score
    assert run.score_model_version == row["score_model_version"] == "1.0"
    assert run.confidence_score == row["confidence_score"] == 88  # timing not measured
    assert run.error_code is None
    assert start <= run.started_at <= run.completed_at <= datetime.now(timezone.utc)
    public = run.model_dump_json()
    assert all(value not in public for value in ("private-", "example.test", row["source_id"], "raw_data"))

    other = AssessmentModuleRun(
        assessment_id=parent, module="infrastructure", module_run_id=uuid4(),
        execution_status="completed", started_at=start, completed_at=run.completed_at,
    )
    detail = AssessmentDetail(
        assessment_id=parent, display_target="example.test", target_type="url",
        status="completed", started_at=start, completed_at=run.completed_at, modules=(other, run),
    )
    assert AssessmentDetail.model_validate_json(detail.model_dump_json()).modules[1] == run
    assert detail.trust.status == "not_calculated"


@pytest.mark.parametrize("status, quality", [("partial", "partial"), ("failed", "insufficient")])
def test_degraded_observation_still_has_a_saved_record(pipeline, status, quality):
    if status == "partial":
        # Normalization can downgrade a successful collector response.
        pipeline.envelope.raw_data["content_type"] = "invalid"
    else:
        pipeline.envelope.collection_status = "failed"
        pipeline.envelope.raw_data = empty_raw_data("behavior")
        pipeline.envelope.error = "private-exception"

    run = execute_behavior_assessment(TARGET, assessment_id=pipeline.assessment_id)
    row, = pipeline.rows
    assert run.collection_status == run.execution_status == status
    assert run.collection_ids == (UUID(pipeline.envelope.collection_id),)
    assert run.data_quality == quality and run.error_code == "collection_" + status
    assert run.persistence_status == "saved" and run.analysis_id == UUID(row["analysis_id"])
    assert run.risk_score is None
    assert run.confidence_score == row["confidence_score"] == (63 if status == "partial" else None)
    assert run.score_model_version == "1.0"
    assert "private-" not in run.model_dump_json()
    pipeline.collect.assert_called_once()


@pytest.mark.parametrize("error, persistence, code", [
    (ConnectionError("private-db"), "failed", "storage_failed"),
    (BehaviorRecordConflict("private-conflict"), "conflict", "storage_conflict"),
])
def test_storage_failure_keeps_score_without_retry(pipeline, monkeypatch, error, persistence, code):
    save = Mock(side_effect=error)
    monkeypatch.setattr(BehaviorResultRepository, "save_result", save)
    run = execute_behavior_assessment(TARGET, assessment_id=pipeline.assessment_id)
    pipeline.collect.assert_called_once()
    save.assert_called_once()
    assert run.execution_status == "completed" and run.persistence_status == persistence
    assert run.error_code == code and run.analysis_id is None
    assert run.risk_score == 0 and run.confidence_score == 88
    assert run.collection_ids == (UUID(pipeline.envelope.collection_id),)
    assert run.finding_ids == run.evidence_ids == ()
    assert "private-" not in run.model_dump_json()


def test_collection_error_takes_priority_over_storage_error(pipeline, monkeypatch):
    pipeline.envelope.raw_data["content_type"] = "invalid"
    monkeypatch.setattr(BehaviorResultRepository, "save_result", Mock(side_effect=ConnectionError))
    run = execute_behavior_assessment(TARGET, assessment_id=pipeline.assessment_id)
    assert run.execution_status == "partial" and run.error_code == "collection_partial"
    assert run.persistence_status == "failed" and run.risk_score is None


def test_analysis_exception_exposes_only_safe_failure_metadata(pipeline, caplog):
    pipeline.collect.side_effect = RuntimeError("private-exception")
    run = execute_behavior_assessment(TARGET, assessment_id=pipeline.assessment_id)
    pipeline.collect.assert_called_once()
    pipeline.client.assert_not_called()
    assert run.assessment_id == pipeline.assessment_id and run.module_run_id != run.assessment_id
    assert run.execution_status == "failed" and run.error_code == "analysis_failed"
    assert run.persistence_status == "not_attempted" and run.data_quality == "insufficient"
    assert run.collection_status is run.analysis_id is run.score_model_version is None
    assert run.collection_ids == run.finding_ids == run.evidence_ids == ()
    assert run.risk_score is run.confidence_score is None
    assert "private-" not in run.model_dump_json() + caplog.text


def test_existing_response_projects_without_io_and_rejects_foreign_ids(pipeline):
    parent = pipeline.assessment_id
    start = datetime.now(timezone.utc)
    response = behavior_analysis.run_behavior_analysis(TARGET, assessment_id=parent)
    kwargs = dict(
        assessment_id=parent, module_run_id=uuid4(),
        started_at=start, completed_at=datetime.now(timezone.utc),
    )
    run = build_behavior_module_run(response, **kwargs)
    assert run.persistence_status == "not_attempted" and run.risk_score == 0
    assert run.analysis_id is None
    assert "private-" not in run.model_dump_json()
    for changes in (
        {"assessment_id": uuid4()}, {"module": "domain"}, {"analysis_id": uuid4()},
        {"persistence_status": "saved"}, {"collection_id": parent},
        {"collection_id": kwargs["module_run_id"]},
    ):
        with pytest.raises(ValueError):
            build_behavior_module_run(response.model_copy(update=changes), **kwargs)
    pipeline.collect.assert_called_once()
    pipeline.client.assert_not_called()


def test_invalid_run_identity_rejected_before_execution(monkeypatch):
    execute = Mock()
    monkeypatch.setattr(behavior_assessment, "execute_behavior", execute)
    parent = uuid4()
    for assessment, run_id in ((parent, parent), ("invalid", None), (parent, "")):
        with pytest.raises(ValueError):
            execute_behavior_assessment(TARGET, assessment_id=assessment, module_run_id=run_id)
    execute.assert_not_called()


def test_unscored_success_is_not_zero_and_preserves_model_version(pipeline):
    start = datetime.now(timezone.utc)
    response = behavior_analysis.run_behavior_analysis(TARGET, assessment_id=pipeline.assessment_id)
    unscored = response.model_copy(update={"risk_score": None, "score_model_version": "v2-test"})
    run = build_behavior_module_run(
        unscored, assessment_id=pipeline.assessment_id, module_run_id=uuid4(),
        started_at=start, completed_at=datetime.now(timezone.utc),
    )
    assert run.execution_status == "completed" and run.data_quality == "insufficient"
    assert run.risk_score is None and run.confidence_score == 88
    assert run.score_model_version == "v2-test"
    pipeline.collect.assert_called_once()
    pipeline.client.assert_not_called()


def test_unmeasured_header_is_not_an_absent_header(pipeline):
    raw = pipeline.envelope.raw_data
    raw.update(content_type="text/html", response_time_seconds=0.0)
    measured = behavior_analysis.run_behavior_analysis(TARGET, assessment_id=pipeline.assessment_id)
    assert measured.risk_score == 5 and measured.confidence_score == 100
    assert "CSP_MISSING" in measured.risk_contributions
    del raw["security_headers"]["csp"]
    unknown = behavior_analysis.run_behavior_analysis(TARGET, assessment_id=pipeline.assessment_id)
    assert unknown.collection_status == "partial" and unknown.risk_score is None
    assert unknown.confidence_score == 75 and unknown.features["has_csp"] is None
    assert "CSP_MISSING" not in unknown.analysis.rules_evaluated
    assert "CSP_MISSING" not in {item.code for item in unknown.analysis.findings}


def test_redirect_only_does_not_imply_a_final_response(pipeline):
    pipeline.envelope.collection_status = "partial"
    pipeline.envelope.error = "redirect interrupted"
    pipeline.envelope.raw_data = dict(empty_raw_data("behavior"), redirect_count=1, redirect_chain=[
        {"from": "https://example.test", "to": "https://other.test", "status_code": 302},
    ])
    result = behavior_analysis.run_behavior_analysis(TARGET, assessment_id=pipeline.assessment_id)
    assert result.confidence_score == 13 and result.risk_score is None
    assert not result.confidence_checks.hsts and not result.confidence_checks.csp


def test_only_linked_stored_ids_are_projected(pipeline):
    db = pipeline.client.return_value
    response = behavior_execution.execute_behavior(TARGET, assessment_id=pipeline.assessment_id)
    repo = BehaviorResultRepository(db)
    record = repo.get(response.analysis_id)
    key = str(record.analysis_id)
    db.store.update(findings=[], evidence=[])
    for item in record.findings_snapshot:
        finding, = db.table("findings").insert(dict(analysis_id=key, code=item.code)).execute().data
        db.table("evidence").insert(dict(
            analysis_id=key, finding_id=finding["id"], source_id=str(record.source_id),
            description="private-text", raw={"secret": "private-body"},
        )).execute()
    response.references = repo.references(record)
    now = datetime.now(timezone.utc)
    run = build_behavior_module_run(response, assessment_id=record.assessment_id,
                                    module_run_id=uuid4(), started_at=now, completed_at=now)
    assert run.finding_ids == tuple(UUID(row["id"]) for row in db.store["findings"])
    assert run.evidence_ids == tuple(UUID(row["id"]) for row in db.store["evidence"])
    assert "private-text" not in response.model_dump_json()
    assert "private-body" not in response.model_dump_json()
    db.store["evidence"][0]["finding_id"] = str(uuid4())
    assert repo.references(record) == ()
