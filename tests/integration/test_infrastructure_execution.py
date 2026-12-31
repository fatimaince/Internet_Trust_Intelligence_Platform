from datetime import datetime, timezone
from uuid import UUID, uuid4

from app.database.repositories import AnalysisRepository, EvidenceRepository, FindingRepository
from app.services import infrastructure_execution as execution
from common.envelope import CollectionEnvelope
from tests.fakes import FakeClient


TABLES = [
    "evidence_sources",
    "analyses",
    "ip_addresses",
    "asn_records",
    "collection_errors",
    "infrastructure_features",
    "findings",
    "evidence",
]


def _envelope(assessment_id: UUID, status: str = "success") -> CollectionEnvelope:
    return CollectionEnvelope(
        assessment_id=str(assessment_id),
        module="infrastructure",
        target="example.com",
        sources=["dns", "team_cymru_dns"],
        collection_status=status,
        raw_data={},
    )


def test_execute_infrastructure_returns_shared_run_with_persisted_references(monkeypatch):
    client = FakeClient(TABLES)
    assessment_id = uuid4()
    envelope = _envelope(assessment_id)
    source_id = str(uuid4())
    client.store["evidence_sources"].append({"id": source_id, "code": "dns"})

    def fake_run_analysis(db, collector, analysis_id, domain, *, assessment_id, history_limit):
        repo = AnalysisRepository(db)
        repo.mark_running(analysis_id)
        now = datetime.now(timezone.utc).isoformat()
        repo.update(
            analysis_id,
            status="completed",
            risk_score=0.0,
            confidence_score=88.0,
            score_model_version="1.0",
            started_at=now,
            completed_at=now,
        )
        finding = FindingRepository(db).add_many([{
            "analysis_id": analysis_id,
            "code": "DNS_CONFIGURATION_VALID",
            "title": "DNS configuration",
            "rationale": "The collected DNS configuration was evaluated.",
            "severity": "info",
            "is_anomaly": False,
            "entity": domain,
            "category": "characteristic",
            "details": {},
            "rule_version": "1.0",
        }])[0]
        EvidenceRepository(db).add_many([{
            "analysis_id": analysis_id,
            "finding_id": finding["id"],
            "source_id": source_id,
            "entity": domain,
            "observed_at": now,
            "collected_at": now,
            "description": "DNS response collected",
            "severity": "info",
            "raw": {},
        }])
        assert UUID(assessment_id) == UUID(envelope.assessment_id)
        return (envelope.collection_id,)

    monkeypatch.setattr(execution, "run_analysis", fake_run_analysis)
    monkeypatch.setattr(execution, "load_saved_envelopes", lambda ids: (envelope,))

    result = execution.execute_infrastructure(
        client,
        collector=object(),
        target="example.com",
        assessment_id=assessment_id,
    )

    assert result.module == "infrastructure"
    assert result.assessment_id == assessment_id
    assert result.module_run_id != result.analysis_id
    assert result.analysis_id is not None
    assert result.collection_ids == (UUID(envelope.collection_id),)
    assert result.execution_status == "completed"
    assert result.persistence_status == "saved"
    assert result.risk_score == 0.0
    assert result.confidence_score == 88.0
    assert result.score_model_version == "1.0"
    assert len(result.finding_ids) == 1
    assert len(result.evidence_ids) == 1


def test_execute_infrastructure_reused_pending_analysis_returns_pending_run(monkeypatch):
    client = FakeClient(TABLES)
    assessment_id = uuid4()

    def unexpected_run(*args, **kwargs):
        raise AssertionError("A reused pending analysis must not run twice")

    monkeypatch.setattr(execution, "run_analysis", unexpected_run)

    first = execution.execute_infrastructure(
        client, object(), "example.com", assessment_id=assessment_id
    )
    second = execution.execute_infrastructure(
        client, object(), "example.com", assessment_id=assessment_id
    )

    assert first.execution_status == "completed" or first.execution_status == "failed"
    assert second.execution_status == "pending"
    assert second.persistence_status == "not_attempted"
    assert second.risk_score is None
    assert second.confidence_score is None


def test_execute_infrastructure_failed_collection_does_not_expose_zero_risk(monkeypatch):
    client = FakeClient(TABLES)
    assessment_id = uuid4()
    envelope = _envelope(assessment_id, status="failed")

    def fake_failed_analysis(db, collector, analysis_id, domain, *, assessment_id, history_limit):
        repo = AnalysisRepository(db)
        repo.mark_running(analysis_id)
        repo.mark_failed(analysis_id, "DNS failed")
        return (envelope.collection_id,)

    monkeypatch.setattr(execution, "run_analysis", fake_failed_analysis)
    monkeypatch.setattr(execution, "load_saved_envelopes", lambda ids: (envelope,))

    result = execution.execute_infrastructure(
        client, object(), "example.com", assessment_id=assessment_id
    )

    assert result.execution_status == "failed"
    assert result.collection_status == "failed"
    assert result.risk_score is None
    assert result.confidence_score is None
    assert result.persistence_status == "failed"
    assert result.error_code == "analysis_failed"
