"""Safe, persistent Reputation result history tests."""

from datetime import datetime, timezone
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
