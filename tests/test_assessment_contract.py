"""Offline contract tests. No application startup or provider clients."""

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from app.schemas.assessment import (
    AssessmentCreateRequest, AssessmentDetail, AssessmentModuleRun, AssessmentSummary, TrustSummary,
)
from app.schemas.integration import EvidenceItem, Finding, ModuleResult
from common.envelope import MODULES, CollectionEnvelope

START = datetime(2026, 1, 2, tzinfo=timezone.utc)
END = START + timedelta(seconds=10)


def run(parent, module, **changes):
    return dict(
        assessment_id=parent, module_run_id=uuid4(), module=module,
        execution_status="completed", collection_status="success",
        analysis_id=uuid4(), collection_ids=[uuid4()],
        started_at=START, completed_at=END,
    ) | changes


@pytest.fixture
def assessment():
    parent = uuid4()
    return dict(
        assessment_id=parent, target_type="url", display_target="example.org",
        started_at=START, completed_at=END, status="completed",
        modules=[run(parent, name) for name in MODULES],
    )


def test_four_modules_history_and_json(assessment):
    domain, infra, behavior, reputation = assessment["modules"]
    domain.update(finding_ids=[uuid4()], evidence_ids=[uuid4()], confidence_score=100)
    infra["collection_ids"].append(uuid4())
    behavior.update(risk_score=0, score_model_version="1.0", persistence_status="saved")
    reputation.update(risk_score=23.5, confidence_score=89.25)
    detail = AssessmentDetail(**assessment)
    assert AssessmentDetail.model_validate_json(detail.model_dump_json()) == detail
    assert len(detail.modules) == 4
    assert len(detail.modules[1].collection_ids) == 2
    assert detail.modules[2].risk_score == 0
    assert detail.modules[2].confidence_score is None
    assert detail.modules[3].risk_score == 23.5
    assert detail.trust.risk_score is detail.trust.trust_score is None
    summary = AssessmentSummary.model_validate(detail.model_dump(exclude={"modules"}))
    assert "modules" not in json.loads(summary.model_dump_json())
    assert summary.assessment_id == detail.assessment_id


def test_creation_is_separate_from_assessment_identity():
    key = uuid4()
    target = "https://user:password@example.org/path?token=private#fragment"
    request = AssessmentCreateRequest(target=target, idempotency_key=key)
    assert request.target.get_secret_value() == target
    assert "private" not in request.model_dump_json() + repr(request)
    assert request.idempotency_key == key
    with pytest.raises(ValidationError):
        AssessmentCreateRequest(target=target, assessment_id=key)
    with pytest.raises(ValidationError):
        AssessmentCreateRequest(target="  ")


@pytest.mark.parametrize("field", ["assessment_id", "module_run_id", "analysis_id", "collection_ids", "module"])
def test_foreign_or_duplicate_identity(assessment, field):
    first, other = assessment["modules"][:2]
    other[field] = uuid4() if field == "assessment_id" else first[field]
    with pytest.raises(ValidationError):
        AssessmentDetail(**assessment)


def test_cross_kind_collision_and_duplicate_references(assessment):
    first, other = assessment["modules"][:2]
    other["analysis_id"] = first["collection_ids"][0]
    with pytest.raises(ValidationError):
        AssessmentDetail(**assessment)
    for field in ("collection_ids", "finding_ids", "evidence_ids"):
        with pytest.raises(ValidationError):
            AssessmentModuleRun(**(first | {field: [uuid4()] * 2}))
    with pytest.raises(ValidationError):
        AssessmentModuleRun(**(first | {"module_run_id": first["assessment_id"]}))


def test_pending_and_running_views_have_no_scores(assessment):
    assessment.update(status="pending", started_at=None, completed_at=None)
    for module in assessment["modules"]:
        module.update(execution_status="pending", started_at=None, completed_at=None,
                      analysis_id=None, collection_ids=[], collection_status=None)
    pending = AssessmentDetail(**assessment)
    assert pending.trust.status == "not_calculated"
    assessment.update(status="running", started_at=START)
    first = assessment["modules"][0]
    first.update(execution_status="running", started_at=START)
    assert AssessmentDetail(**assessment).modules[0].risk_score is None
    first.update(started_at=START - timedelta(seconds=1))
    with pytest.raises(ValidationError, match="before assessment"):
        AssessmentDetail(**assessment)


@pytest.mark.parametrize("fields", [
    {"error_code": "TimeoutError(private)"},
    {"score_model_version": "https://example.org?secret"},
    {"raw_data": {"secret": "bad"}},
    {"data_quality": "insufficient", "risk_score": 0},
    {"collection_status": "failed"},
    {"analysis_id": "not-a-uuid"},
])
def test_invalid_module_metadata(fields):
    with pytest.raises(ValidationError):
        AssessmentModuleRun(**run(uuid4(), "behavior", **fields))


@pytest.mark.parametrize("value", [-1, 101, True, "0", float("nan"), float("inf")])
@pytest.mark.parametrize("field", ["risk_score", "confidence_score", "trust_score"])
def test_invalid_scores(value, field):
    with pytest.raises(ValidationError):
        TrustSummary(**({"status": "calculated", "score_model_version": "v1", "risk_score": 5} | {field: value}))
    if field != "trust_score":
        with pytest.raises(ValidationError):
            AssessmentModuleRun(**run(uuid4(), "behavior", **{field: value}))


@pytest.mark.parametrize("status", ["failed", "timed_out", "skipped", "pending", "running"])
def test_missing_module_never_contributes_zero(status):
    fields = run(uuid4(), "domain", execution_status=status, collection_status=None)
    if status in ("pending", "running"):
        fields["completed_at"] = None
    if status == "pending":
        fields["started_at"] = None
    assert AssessmentModuleRun(**fields).risk_score is None
    with pytest.raises(ValidationError):
        AssessmentModuleRun(**fields, risk_score=0)


def test_partial_outcome_and_storage_are_independent(assessment):
    assessment["status"] = "partial"
    behavior, reputation = assessment["modules"][2:]
    behavior.update(persistence_status="failed", analysis_id=None, risk_score=0)
    reputation.update(execution_status="failed", collection_status="failed",
                      confidence_score=0, error_code="collection_failed")
    result = AssessmentDetail(**assessment)
    assert result.modules[2].risk_score == result.modules[3].confidence_score == 0
    assert result.modules[3].risk_score is None
    assert result.trust.risk_score is None
    behavior.update(persistence_status="saved")
    with pytest.raises(ValidationError):
        AssessmentDetail(**assessment)


def test_no_overall_score_without_module_data_or_policy(assessment):
    with pytest.raises(ValidationError):
        TrustSummary(risk_score=0)
    with pytest.raises(ValidationError):
        TrustSummary(status="calculated", trust_score=100)
    assessment["trust"] = dict(status="calculated", risk_score=0, score_model_version="example-v1")
    with pytest.raises(ValidationError):
        AssessmentDetail(**assessment)
    assessment["modules"][0]["risk_score"] = 0
    assert AssessmentDetail(**assessment).trust.risk_score == 0


@pytest.mark.parametrize("changes", [
    {"started_at": END + timedelta(seconds=1)}, {"completed_at": None},
    {"started_at": START.replace(tzinfo=None)}, {"status": "failed"},
    {"modules": []}, {"display_target": "https://user:pass@example.org/path?q=secret#fragment"},
    {"display_target": "example.org?q=secret"}, {"error_code": "RuntimeError: internal"},
    {"error": "raw exception"}, {"idempotency_key": uuid4()},
])
def test_invalid_summary_or_detail(assessment, changes):
    with pytest.raises(ValidationError):
        AssessmentDetail(**(assessment | changes))


def test_projection_reuses_existing_types_and_discards_private_fields():
    parent = uuid4()
    target = "https://example.org/path?token=secret#private"
    item = EvidenceItem(source="dns", entity=target, observed_at=START,
                        description="private", raw={"exception": "private"})
    result = ModuleResult(
        module="infrastructure", entity=target, risk_score=0, analyzed_at=END,
        findings=[Finding(code="TEST", title="private", rationale="private", evidence=[item])],
    )
    envelope = CollectionEnvelope(
        module=result.module, assessment_id=str(parent), target=target, sources=["dns"],
        collection_status="success", collected_at=START.isoformat(), raw_data={"url": target},
        error="private",
    )

    def project(*envelopes):
        return AssessmentModuleRun.from_result(
            result, envelopes=envelopes, assessment_id=parent, module_run_id=uuid4(),
            execution_status="completed", started_at=START, completed_at=END,
        )

    projected = project(envelope)
    assert projected.collection_ids == (UUID(envelope.collection_id),)
    assert projected.risk_score == 0
    assert "private" not in projected.model_dump_json()
    assert "secret" not in projected.model_dump_json()
    assert result.entity == target
    second = envelope.model_copy(update={"collection_id": str(uuid4()), "collection_status": "partial"})
    joint = project(envelope, second)
    assert len(joint.collection_ids) == 2 and joint.collection_status == "partial"
    for change in ({"module": "domain"}, {"assessment_id": str(uuid4())}):
        with pytest.raises(ValueError, match="Foreign collection"):
            project(envelope.model_copy(update=change))
    with pytest.raises(ValidationError, match="Unassessable"):
        project(envelope.model_copy(update={"collection_status": "failed"}))


def test_published_examples_are_valid():
    doc = (Path(__file__).resolve().parents[1] / "docs/assessment-contract.md").read_text(encoding="utf8")
    examples = re.findall(r"```json\n(.*?)\n```", doc, re.S)
    assert [AssessmentDetail.model_validate_json(case).status for case in examples] == [
        "completed", "partial", "failed",
    ]
