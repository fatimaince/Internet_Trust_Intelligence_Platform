"""Safe, persistent Reputation result history tests."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.database.repositories import ReputationRepository
from app.schemas.integration import Finding, ModuleResult
from app.schemas.reputation import ReputationAnalyzeResponse
from tests.fakes import FakeClient


def sample_response():
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    result = ModuleResult(
        module="reputation",
        entity="https://example.org/path?ref=public#fragment",
        risk_score=42.5,
        confidence_score=81.0,
        analyzed_at=now,
        findings=[
            Finding(
                code="REP_MALICIOUS_VERDICT",
                title="Malicious verdict",
                rationale="Multiple providers reported malicious indicators.",
                severity="high",
                is_anomaly=False,
                evidence=[],
            )
        ],
    )
    return ReputationAnalyzeResponse(
        analysis_id=uuid4(),
        assessment_id=uuid4(),
        collection_id=uuid4(),
        collection_status="success",
        collected_at=now,
        rules_version="1.0.0",
        score_model_version="1.0.0",
        sources=("virustotal", "urlhaus"),
        module_result=result,
    )


def test_save_and_read_reputation_history_redacts_target_and_payload():
    db = FakeClient(["reputation_results"])
    repo = ReputationRepository(db)
    response = sample_response()

    repo.save("https://example.org/private-path?token=secret", response)

    row = db.store["reputation_results"][0]
    assert row["target_host"] == "example.org"
    assert row["target_type"] == "url"
    assert row["analysis_id"] == str(response.analysis_id)
    assert row["risk_score"] == 42.5
    assert row["sources"] == ["virustotal", "urlhaus"]
    assert "private-path" not in str(row)
    assert "token" not in str(row)
    assert "secret" not in str(row)
    assert "evidence" not in row["findings"][0]

    restored = repo.get_detail(str(response.analysis_id))
    assert restored is not None
    assert restored.analysis_id == response.analysis_id
    assert restored.module_result.entity == "example.org"
    assert restored.module_result.risk_score == 42.5
    assert restored.module_result.findings[0].code == "REP_MALICIOUS_VERDICT"
    assert restored.module_result.findings[0].evidence == []
    summaries = repo.list_summaries(10, "https://example.org/another/path")
    assert len(summaries) == 1
    assert summaries[0].analysis_id == response.analysis_id
    assert summaries[0].display_target == "example.org"


def test_reputation_history_limits_and_missing_detail():
    repo = ReputationRepository(FakeClient(["reputation_results"]))
    assert repo.list_summaries(20) == []
    assert repo.get_detail(str(uuid4())) is None
    for invalid in (0, 101):
        try:
            repo.list_summaries(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid history limit must be rejected")


def historical_response(
    *,
    risk: float | None,
    confidence: float,
    seconds: int,
    version: str = "1.0.0",
    collection_status: str = "success",
):
    response = sample_response()
    instant = datetime(2027, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    module_result = response.module_result.model_copy(update={
        "risk_score": risk,
        "confidence_score": confidence,
        "analyzed_at": instant,
    })
    return response.model_copy(update={
        "collected_at": instant,
        "score_model_version": version,
        "collection_status": collection_status,
        "error_code": None if collection_status == "success" else f"collection_{collection_status}",
        "module_result": module_result,
    })


def test_target_history_compares_only_the_previous_successful_same_version_result():
    db = FakeClient(["reputation_results"])
    repo = ReputationRepository(db)
    previous = historical_response(risk=30.0, confidence=70.0, seconds=10)
    current = historical_response(risk=42.5, confidence=81.0, seconds=20)

    repo.save("example.org", previous)
    repo.save("example.org", current)

    history = repo.list_summaries(1, "https://example.org/path")
    assert len(history) == 1
    comparison = history[0].baseline_comparison
    assert comparison.status == "comparable"
    assert comparison.previous_analysis_id == previous.analysis_id
    assert comparison.previous_risk_score == 30.0
    assert comparison.risk_score_delta == 12.5
    assert comparison.previous_confidence_score == 70.0
    assert comparison.confidence_score_delta == 11.0

    # The unfiltered, cross-target history does not imply a baseline comparison.
    unfiltered = repo.list_summaries(2)
    assert all(item.baseline_comparison.status == "not_requested" for item in unfiltered)


def test_target_history_marks_first_result_as_having_no_baseline():
    repo = ReputationRepository(FakeClient(["reputation_results"]))
    only = historical_response(risk=0.0, confidence=85.0, seconds=10)
    repo.save("example.org", only)

    history = repo.list_summaries(10, "example.org")
    assert len(history) == 1
    assert history[0].baseline_comparison.status == "no_baseline"
    assert history[0].baseline_comparison.risk_score_delta is None


def test_target_history_does_not_compare_different_scoring_versions_or_partial_data():
    db = FakeClient(["reputation_results"])
    repo = ReputationRepository(db)
    old = historical_response(risk=30.0, confidence=70.0, seconds=10)
    new_version = historical_response(risk=42.5, confidence=81.0, seconds=20, version="2.0.0")
    repo.save("example.org", old)
    repo.save("example.org", new_version)
    assert repo.list_summaries(1, "example.org")[0].baseline_comparison.status == "version_mismatch"

    db = FakeClient(["reputation_results"])
    repo = ReputationRepository(db)
    complete = historical_response(risk=30.0, confidence=70.0, seconds=10)
    partial = historical_response(
        risk=42.5, confidence=81.0, seconds=20, collection_status="partial",
    )
    repo.save("example.org", complete)
    repo.save("example.org", partial)
    comparison = repo.list_summaries(1, "example.org")[0].baseline_comparison
    assert comparison.status == "insufficient_data"
    assert comparison.risk_score_delta is None
