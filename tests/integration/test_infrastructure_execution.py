from datetime import datetime, timezone
from uuid import UUID, uuid4

from app.database.collection_envelopes import CollectionEnvelopeRepository
from app.database.repositories import AnalysisRepository, EvidenceRepository, FindingRepository
from app.services import infrastructure_execution as execution
from app.services.infrastructure_analysis import request_analysis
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
    "collection_envelopes",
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
        assert assessment_id == UUID(envelope.assessment_id)
        CollectionEnvelopeRepository(db).add_many([envelope])
        return (envelope.collection_id,)

    monkeypatch.setattr(execution, "run_analysis", fake_run_analysis)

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


def test_execute_infrastructure_does_not_reuse_active_analysis_from_another_assessment(monkeypatch):
    client = FakeClient(TABLES)
    assessment_id = uuid4()
    envelope = _envelope(assessment_id, status="success")
    unrelated = request_analysis(client, "example.com")

    def fake_run_analysis(db, collector, analysis_id, domain, *, assessment_id, history_limit):
        assert analysis_id != unrelated.row["id"]
        assert UUID(str(assessment_id)) == UUID(envelope.assessment_id)
        repo = AnalysisRepository(db)
        repo.mark_running(analysis_id)
        now = datetime.now(timezone.utc).isoformat()
        repo.update(
            analysis_id,
            status="completed",
            risk_score=0.0,
            confidence_score=85.0,
            score_model_version="1.0",
            started_at=now,
            completed_at=now,
        )
        CollectionEnvelopeRepository(db).add_many([envelope])
        return (envelope.collection_id,)

    monkeypatch.setattr(execution, "run_analysis", fake_run_analysis)

    result = execution.execute_infrastructure(
        client, object(), "example.com", assessment_id=assessment_id
    )

    assert result.execution_status == "completed"
    assert result.assessment_id == assessment_id
    assert result.analysis_id != UUID(unrelated.row["id"])
    assert result.collection_ids == (UUID(envelope.collection_id),)
    assert result.persistence_status == "saved"
    assert result.risk_score == 0.0
    assert result.confidence_score == 85.0

    # The public API keeps its existing domain-based reuse behaviour.
    still_reusable = request_analysis(client, "example.com")
    assert still_reusable.reused is True
    assert still_reusable.row["id"] == unrelated.row["id"]


def test_execute_infrastructure_failed_collection_does_not_expose_zero_risk(monkeypatch):
    client = FakeClient(TABLES)
    assessment_id = uuid4()
    envelope = _envelope(assessment_id, status="failed")

    source_id = str(uuid4())
    client.store["evidence_sources"].append({"id": source_id, "code": "dns"})
    persisted = {}

    def fake_failed_analysis(db, collector, analysis_id, domain, *, assessment_id, history_limit):
        repo = AnalysisRepository(db)
        repo.mark_running(analysis_id)
        finding = FindingRepository(db).add_many([{
            "analysis_id": analysis_id,
            "code": "PARTIAL_DNS_FINDING",
            "title": "Partial DNS finding",
            "rationale": "A finding was persisted before a later pipeline failure.",
            "severity": "low",
            "is_anomaly": False,
            "entity": domain,
            "category": "data_quality",
            "details": {},
            "rule_version": "1.0",
        }])[0]
        evidence = EvidenceRepository(db).add_many([{
            "analysis_id": analysis_id,
            "finding_id": finding["id"],
            "source_id": source_id,
            "entity": domain,
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "description": "Partial DNS evidence",
            "severity": "low",
            "raw": {},
        }])[0]
        persisted["finding_id"] = finding["id"]
        persisted["evidence_id"] = evidence["id"]
        repo.mark_failed(analysis_id, "DNS failed")
        CollectionEnvelopeRepository(db).add_many([envelope])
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
    assert result.finding_ids == (UUID(persisted["finding_id"]),)
    assert result.evidence_ids == (UUID(persisted["evidence_id"]),)


def test_execute_infrastructure_partial_collection_returns_partial_run(monkeypatch):
    client = FakeClient(TABLES)
    assessment_id = uuid4()
    envelope = _envelope(assessment_id, status="partial")

    def fake_partial_analysis(db, collector, analysis_id, domain, *, assessment_id, history_limit):
        repo = AnalysisRepository(db)
        repo.mark_running(analysis_id)
        now = datetime.now(timezone.utc).isoformat()
        repo.update(
            analysis_id,
            status="completed",
            risk_score=12.0,
            confidence_score=70.0,
            score_model_version="1.0",
            started_at=now,
            completed_at=now,
        )
        CollectionEnvelopeRepository(db).add_many([envelope])
        return (envelope.collection_id,)

    monkeypatch.setattr(execution, "run_analysis", fake_partial_analysis)
    monkeypatch.setattr(execution, "load_saved_envelopes", lambda ids: (envelope,))

    result = execution.execute_infrastructure(
        client,
        collector=object(),
        target="example.com",
        assessment_id=assessment_id,
    )

    assert result.execution_status == "partial"
    assert result.collection_status == "partial"
    assert result.data_quality == "partial"
    assert result.persistence_status == "saved"
    assert result.error_code == "collection_partial"
    assert result.risk_score == 12.0
    assert result.confidence_score == 70.0
    assert result.score_model_version == "1.0"

