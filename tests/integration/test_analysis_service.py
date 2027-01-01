from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

import app.services.infrastructure_analysis as svc
from app.schemas.assessment import AssessmentModuleRun
from app.services.infrastructure_assessment import build_assessment_module_run
from app.schemas.integration import ModuleResult
from common.envelope import CollectionEnvelope
from app.database.repositories import AnalysisRepository
from app.services.infrastructure_analysis import CapacityExceeded, request_analysis, run_analysis
from modules.infrastructure.collectors.cymru import CymruAsnClient
from modules.infrastructure.collectors.errors import DnsNoData, DnsTimeout, InvalidDomainError
from modules.infrastructure.collectors.service import InfrastructureCollector
from modules.infrastructure.collectors.transport import AddressAnswer, TxtAnswer
from tests.fakes import FakeClient
from tests.infrastructure.fakes_dns import FakeTransport

TABLES = ["evidence_sources", "analyses", "ip_addresses", "asn_records", "collection_errors",
          "infrastructure_features", "findings", "evidence", "collection_envelopes"]
ORIGIN = ('"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"')
ASN = '"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"'


def collector(responses):
    t = FakeTransport(responses)
    ns = lambda _: None
    return InfrastructureCollector(t, CymruAsnClient(t, sleep=ns, retry_attempts=1), retry_attempts=1, sleep=ns)


def good(ips=("1.1.1.1", "10.0.0.5")):
    return collector({("example.com", "A"): AddressAnswer(list(ips), 300), ("example.com", "AAAA"): DnsNoData("x"),
                      ("1.1.1.1.origin.asn.cymru.com", "TXT"): TxtAnswer([ORIGIN], 14400),
                      ("AS13335.asn.cymru.com", "TXT"): TxtAnswer([ASN], 86400)})


def start(c, domain="example.com"):
    return request_analysis(c, domain).row


def test_run_analysis_success_persists_everything():
    c = FakeClient(TABLES)
    row = start(c)
    assert row["status"] == "pending" and row["domain"] == "example.com"
    run_analysis(c, good(), row["id"], "example.com")
    a = AnalysisRepository(c).get(row["id"])
    assert a["status"] == "completed" and a["started_at"] and a["completed_at"] and a.get("error_message") is None
    assert a["risk_score"] == 10.0 and a["risk_level"] == "low" and a["assessment_status"] == "assessed"
    assert a["confidence_score"] is not None and a["confidence_level"] and a["score_model_version"] == "1.0"
    assert a["data_quality"]["ips_valid"] == 2 and a["score_breakdown"]["risk"]["contributions"]
    assert len(c.store["ip_addresses"]) == 2 and len(c.store["asn_records"]) == 2
    codes = {f["code"] for f in c.store["findings"]}
    assert {"INFRA_PROFILE", "NON_GLOBAL_IP_IN_PUBLIC_DNS", "NO_BASELINE"} <= codes     # ilk analiz: baseline yok
    assert c.store["evidence"] and all(e["finding_id"] for e in c.store["evidence"])
    assert c.store["infrastructure_features"][0]["analysis_id"] == row["id"]
    assert {s["code"] for s in c.store["evidence_sources"]} == {"dns", "team_cymru_dns", "analysis_history"}


def test_second_run_uses_history_for_anomaly_detection():
    c = FakeClient(TABLES)
    first = start(c)
    run_analysis(c, good(), first["id"], "example.com")
    AnalysisRepository(c).update(first["id"], status="completed")
    other = collector({("example.com", "A"): AddressAnswer(["8.8.8.8"], 300), ("example.com", "AAAA"): DnsNoData("x"),
                       ("8.8.8.8.origin.asn.cymru.com", "TXT"): TxtAnswer(['"15169 | 8.8.8.0/24 | US | arin | 2000-03-30"'], 14400),
                       ("AS15169.asn.cymru.com", "TXT"): TxtAnswer(['"15169 | US | arin | 2000-03-30 | GOOGLE, US"'], 86400)})
    second = request_analysis(c, "example.com", reuse_minutes=0).row
    assert second["id"] != first["id"]
    run_analysis(c, other, second["id"], "example.com")
    codes = {f["code"] for f in c.store["findings"] if f["analysis_id"] == second["id"]}
    assert "NO_BASELINE" not in codes and "ASN_SET_REPLACED" in codes
    hist_ev = [e for e in c.store["evidence"] if e["analysis_id"] == second["id"] and e["raw"].get("baseline_analysis_id")]
    assert hist_ev and hist_ev[0]["raw"]["baseline_analysis_id"] == first["id"]


def test_failure_marks_failed_without_leaking_details():
    class Boom:
        def collect(self, d):
            raise RuntimeError("super-secret-token-123")
    c = FakeClient(TABLES)
    row = start(c)
    run_analysis(c, Boom(), row["id"], "example.com")                  # istisna fırlatmamalı
    a = AnalysisRepository(c).get(row["id"])
    assert a["status"] == "failed" and "RuntimeError" in a["error_message"] and "secret" not in a["error_message"]


def test_dns_error_marks_failed_but_keeps_partial_results():
    col = collector({("example.com", "A"): DnsTimeout("t"), ("example.com", "AAAA"): DnsTimeout("t")})
    c = FakeClient(TABLES)
    row = start(c)
    run_analysis(c, col, row["id"], "example.com")
    a = AnalysisRepository(c).get(row["id"])
    assert a["status"] == "failed" and "DNS" in a["error_message"]
    assert {f["code"] for f in c.store["findings"]} == {"DNS_RESOLUTION_ERROR", "NO_BASELINE"}
    assert a["risk_score"] is None and a["assessment_status"] == "not_assessable"


def test_nxdomain_completes_with_no_risk_score():
    c = FakeClient(TABLES)
    row = start(c, "yok.example")
    run_analysis(c, collector({}), row["id"], "yok.example")
    a = AnalysisRepository(c).get(row["id"])
    assert a["status"] == "completed" and a["risk_score"] is None and a["risk_level"] == "not_assessed"


def test_history_failure_does_not_fail_analysis():
    orig = svc.load_history
    svc.load_history = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db"))
    try:
        c = FakeClient(TABLES)
        row = start(c)
        run_analysis(c, good(), row["id"], "example.com")
    finally:
        svc.load_history = orig
    a = AnalysisRepository(c).get(row["id"])
    assert a["status"] == "completed"
    assert "NO_BASELINE" not in {f["code"] for f in c.store["findings"]}      # anomali adımı hiç çalışmadı


def test_request_normalizes_and_rejects_invalid():
    c = FakeClient(TABLES)
    assert request_analysis(c, "  Example.COM. ").row["domain"] == "example.com"
    for bad in ("http://x.com", "1.2.3.4", "", "localhost"):
        try:
            request_analysis(c, bad); raised = False
        except InvalidDomainError:
            raised = True
        assert raised, bad


def test_inflight_reuse_capacity_and_stale():
    c = FakeClient(TABLES)
    a = request_analysis(c, "a.com")
    assert a.reused is False
    again = request_analysis(c, "A.com")
    assert again.reused is True and again.row["id"] == a.row["id"]          # aynı domain: aktif analiz yeniden kullanıldı
    assert len(c.store["analyses"]) == 1
    b = request_analysis(c, "b.com", max_concurrent=2)
    assert b.reused is False
    try:
        request_analysis(c, "c.com", max_concurrent=2); raised = False
    except CapacityExceeded:
        raised = True
    assert raised and len(c.store["analyses"]) == 2                          # kapasite doluyken kayıt oluşmadı
    # tamamlanan analiz kapasiteyi boşaltır
    AnalysisRepository(c).update(a.row["id"], status="completed")
    assert request_analysis(c, "c.com", max_concurrent=2).reused is False
    # çok eski (çökmüş) pending kayıtlar aktif sayılmaz
    old = (datetime.now(timezone.utc) - timedelta(minutes=60)).isoformat()
    for r in c.store["analyses"]:
        r["created_at"] = old
    assert request_analysis(c, "d.com", max_concurrent=1, stale_minutes=15).reused is False
    # reuse penceresi dışında: aynı domain için yeni kayıt
    c2 = FakeClient(TABLES)
    x = request_analysis(c2, "x.com")
    c2.store["analyses"][0]["created_at"] = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    y = request_analysis(c2, "x.com", reuse_minutes=5, stale_minutes=15)
    assert y.reused is False and y.row["id"] != x.row["id"]



def capture_envelopes(saved):
    """Adapt the test recorder to the repository's batched insert contract."""
    def save_many(self, records):
        records = tuple(records)
        saved.extend(records)
        return tuple(CollectionEnvelope.model_validate(record) for record in records)
    return save_many


def test_run_analysis_uses_distinct_shared_assessment_id(monkeypatch):
    c = FakeClient(TABLES)
    row = start(c)
    assessment_id = str(uuid4())
    saved = []
    monkeypatch.setattr(svc.CollectionEnvelopeRepository, "save_many", capture_envelopes(saved))

    collection_ids = run_analysis(
        c, good(), row["id"], "example.com", assessment_id=assessment_id
    )

    assert saved
    assert {record["assessment_id"] for record in saved} == {assessment_id}
    assert all(record["module"] == "infrastructure" for record in saved)
    assert len(collection_ids) == len(saved)
    assert set(collection_ids) == {record["collection_id"] for record in saved}
    assert all(UUID(value) for value in collection_ids)
    assert assessment_id != row["id"]


def test_run_analysis_generates_assessment_id_when_called_standalone(monkeypatch):
    c = FakeClient(TABLES)
    row = start(c)
    saved = []
    monkeypatch.setattr(svc.CollectionEnvelopeRepository, "save_many", capture_envelopes(saved))

    collection_ids = run_analysis(c, good(), row["id"], "example.com")

    assert saved
    assessment_ids = {record["assessment_id"] for record in saved}
    assert len(assessment_ids) == 1
    generated_assessment_id = assessment_ids.pop()
    assert UUID(generated_assessment_id)
    assert generated_assessment_id != row["id"]
    assert set(collection_ids) == {record["collection_id"] for record in saved}


def test_run_analysis_output_projects_into_shared_module_run(monkeypatch):
    c = FakeClient(TABLES)
    row = start(c)
    assessment_id = uuid4()
    saved = []
    monkeypatch.setattr(svc.CollectionEnvelopeRepository, "save_many", capture_envelopes(saved))

    collection_ids = run_analysis(
        c, good(), row["id"], "example.com", assessment_id=assessment_id
    )
    now = datetime.now(timezone.utc)
    result = ModuleResult(
        module="infrastructure",
        entity="example.com",
        risk_score=10.0,
        confidence_score=90.0,
        analyzed_at=now,
    )
    run = AssessmentModuleRun.from_result(
        result,
        assessment_id=assessment_id,
        envelopes=tuple(CollectionEnvelope.model_validate(record) for record in saved),
        module_run_id=uuid4(),
        analysis_id=UUID(row["id"]),
        execution_status="completed",
        started_at=now,
        completed_at=now,
        persistence_status="saved",
    )

    assert {str(value) for value in run.collection_ids} == set(collection_ids)
    assert run.assessment_id == assessment_id
    assert run.analysis_id == UUID(row["id"])
    assert run.risk_score == 10.0
    assert run.persistence_status == "saved"


def test_run_analysis_preserves_saved_collection_ids_when_later_persistence_fails(monkeypatch):
    c = FakeClient(TABLES)
    row = start(c)
    assessment_id = uuid4()
    saved = []
    monkeypatch.setattr(svc.CollectionEnvelopeRepository, "save_many", capture_envelopes(saved))

    def fail_features(*args, **kwargs):
        raise RuntimeError("feature persistence failed")

    monkeypatch.setattr(svc, "save_features", fail_features)

    collection_ids = run_analysis(
        c, good(), row["id"], "example.com", assessment_id=assessment_id
    )

    analysis = AnalysisRepository(c).get(row["id"])
    assert analysis["status"] == "failed"
    assert len(collection_ids) == len(saved)
    assert set(collection_ids) == {record["collection_id"] for record in saved}



def test_run_analysis_rejects_assessment_id_equal_to_local_analysis_id(monkeypatch):
    client = FakeClient(TABLES)
    row = start(client)
    saved = []
    monkeypatch.setattr(svc.CollectionEnvelopeRepository, "save_many", capture_envelopes(saved))

    collection_ids = run_analysis(
        client, good(), row["id"], "example.com", assessment_id=row["id"]
    )

    analysis = AnalysisRepository(client).get(row["id"])
    assert collection_ids == ()
    assert saved == []
    assert analysis["status"] == "failed"


def test_run_analysis_returns_collection_ids_for_dns_partial_failure(monkeypatch):
    client = FakeClient(TABLES)
    row = start(client)
    saved = []
    monkeypatch.setattr(svc.CollectionEnvelopeRepository, "save_many", capture_envelopes(saved))
    col = collector({
        ("example.com", "A"): DnsTimeout("timeout"),
        ("example.com", "AAAA"): DnsTimeout("timeout"),
    })

    collection_ids = run_analysis(client, col, row["id"], "example.com")

    analysis = AnalysisRepository(client).get(row["id"])
    assert analysis["status"] == "failed"
    assert saved
    assert set(collection_ids) == {record["collection_id"] for record in saved}
    assert all(record["collection_status"] == "failed" for record in saved)



def test_infrastructure_assessment_adapter_preserves_scores_and_real_references(monkeypatch):
    client = FakeClient(TABLES)
    row = start(client)
    assessment_id = uuid4()
    saved = []
    monkeypatch.setattr(svc.CollectionEnvelopeRepository, "save_many", capture_envelopes(saved))

    collection_ids = run_analysis(
        client, good(), row["id"], "example.com", assessment_id=assessment_id
    )
    now = datetime.now(timezone.utc)
    finding_ids = tuple(
        UUID(record["id"])
        for record in client.store["findings"]
        if record["analysis_id"] == row["id"]
    )
    evidence_ids = tuple(
        UUID(record["id"])
        for record in client.store["evidence"]
        if record["analysis_id"] == row["id"]
    )
    assert finding_ids
    assert evidence_ids
    result = ModuleResult(
        module="infrastructure",
        entity="example.com",
        risk_score=0.0,
        confidence_score=87.5,
        analyzed_at=now,
    )

    run = build_assessment_module_run(
        result=result,
        assessment_id=assessment_id,
        module_run_id=uuid4(),
        analysis_id=UUID(row["id"]),
        collection_records=saved,
        execution_status="completed",
        started_at=now,
        completed_at=now,
        persistence_status="saved",
        data_quality="sufficient",
        score_model_version="1.0",
        finding_ids=finding_ids,
        evidence_ids=evidence_ids,
    )

    assert run.module == "infrastructure"
    assert run.assessment_id == assessment_id
    assert run.analysis_id == UUID(row["id"])
    assert {str(value) for value in run.collection_ids} == set(collection_ids)
    assert run.risk_score == 0.0
    assert run.confidence_score == 87.5
    assert run.score_model_version == "1.0"
    assert run.finding_ids == finding_ids
    assert run.evidence_ids == evidence_ids


def test_infrastructure_assessment_adapter_rejects_foreign_module_and_envelope():
    now = datetime.now(timezone.utc)
    assessment_id = uuid4()
    result = ModuleResult(
        module="infrastructure",
        entity="example.com",
        risk_score=None,
        confidence_score=None,
        analyzed_at=now,
    )
    foreign = CollectionEnvelope(
        assessment_id=str(assessment_id),
        module="domain",
        target="example.com",
        sources=["dns"],
        collection_status="success",
        raw_data={},
    )

    with pytest.raises(ValueError, match="Infrastructure dışı"):
        build_assessment_module_run(
            result=result,
            assessment_id=assessment_id,
            module_run_id=uuid4(),
            analysis_id=uuid4(),
            collection_records=(foreign,),
            execution_status="completed",
            started_at=now,
            completed_at=now,
            persistence_status="saved",
        )


def test_infrastructure_assessment_adapter_preserves_unassessable_none():
    now = datetime.now(timezone.utc)
    assessment_id = uuid4()
    result = ModuleResult(
        module="infrastructure",
        entity="example.com",
        risk_score=None,
        confidence_score=None,
        analyzed_at=now,
    )

    run = build_assessment_module_run(
        result=result,
        assessment_id=assessment_id,
        module_run_id=uuid4(),
        analysis_id=uuid4(),
        collection_records=(),
        execution_status="failed",
        started_at=now,
        completed_at=now,
        persistence_status="failed",
        data_quality="insufficient",
        collection_status="failed",
        error_code="collection_failed",
    )

    assert run.risk_score is None
    assert run.confidence_score is None
    assert run.collection_ids == ()
    assert run.execution_status == "failed"

