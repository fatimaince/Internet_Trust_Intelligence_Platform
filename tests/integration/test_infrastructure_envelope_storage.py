from types import SimpleNamespace
from uuid import uuid4

from app.database.collection_envelopes import CollectionEnvelopeRepository
from app.database.repositories import AnalysisRepository
from app.services import infrastructure_analysis
from common.envelope import CollectionEnvelope
from tests.fakes import FakeClient


def test_run_analysis_persists_envelopes_to_database_without_local_json(tmp_path, monkeypatch):
    client = FakeClient(["analyses", "collection_envelopes"])
    assessment_id = uuid4()
    analysis = AnalysisRepository(client).create(
        "example.com", requested_by="test", module="infrastructure"
    )
    envelope = CollectionEnvelope(
        assessment_id=str(assessment_id),
        module="infrastructure",
        target="example.com",
        sources=["dns", "cymru"],
        collection_status="success",
        raw_data={"ip_address": "203.0.113.15", "asn": "AS64500"},
    )
    cleaned = SimpleNamespace(dns_status="resolved")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(infrastructure_analysis, "ensure_sources", lambda db: None)
    monkeypatch.setattr(infrastructure_analysis, "load_history", lambda *args, **kwargs: [])
    monkeypatch.setattr(infrastructure_analysis, "clean_collection", lambda result: cleaned)
    monkeypatch.setattr(infrastructure_analysis, "extract_features", lambda value: object())
    monkeypatch.setattr(infrastructure_analysis, "analyze", lambda *args, **kwargs: object())
    monkeypatch.setattr(infrastructure_analysis, "score_infrastructure", lambda *args, **kwargs: object())
    monkeypatch.setattr(infrastructure_analysis, "build_evidence", lambda *args, **kwargs: [])
    monkeypatch.setattr(infrastructure_analysis, "persist_collection", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        infrastructure_analysis,
        "build_envelopes",
        lambda value, supplied_assessment_id: [envelope.model_dump()],
    )
    monkeypatch.setattr(infrastructure_analysis, "save_features", lambda *args, **kwargs: None)
    monkeypatch.setattr(infrastructure_analysis, "save_findings", lambda *args, **kwargs: [])
    monkeypatch.setattr(infrastructure_analysis, "save_evidence", lambda *args, **kwargs: None)
    monkeypatch.setattr(infrastructure_analysis, "save_scores", lambda *args, **kwargs: None)

    ids = infrastructure_analysis.run_analysis(
        client,
        collector=SimpleNamespace(collect=lambda domain: object()),
        analysis_id=analysis["id"],
        domain="example.com",
        assessment_id=assessment_id,
    )

    assert ids == (envelope.collection_id,)
    stored = CollectionEnvelopeRepository(client).get_many(ids)
    assert len(stored) == 1
    assert stored[0].assessment_id == str(assessment_id)
    assert stored[0].raw_data["ip_address"] == "203.0.113.15"
    assert AnalysisRepository(client).get(analysis["id"])["status"] == "completed"
    assert not (tmp_path / "data" / "infrastructure").exists()
