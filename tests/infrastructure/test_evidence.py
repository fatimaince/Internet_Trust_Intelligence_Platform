import json
from datetime import datetime, timedelta, timezone

from app.database.evidence_store import save_evidence
from app.database.finding_store import save_findings
from app.database.repositories import AnalysisRepository, EvidenceRepository, EvidenceSourceRepository
from modules.infrastructure.analyzers.engine import analyze
from modules.infrastructure.analyzers.findings import SEVERITIES
from modules.infrastructure.analyzers.rules import RULES
from modules.infrastructure.anomaly.detector import ANOMALY_RULES
from modules.infrastructure.cleaners.pipeline import clean_collection
from modules.infrastructure.collectors.cymru import CymruAsnClient
from modules.infrastructure.collectors.errors import DnsNoData
from modules.infrastructure.collectors.service import InfrastructureCollector
from modules.infrastructure.collectors.transport import AddressAnswer, TxtAnswer
from modules.infrastructure.evidence.builder import EVIDENCE_KINDS, _Builder, build_evidence
from modules.infrastructure.evidence.sources import CYMRU, DNS, HISTORY, SOURCE_DEFINITIONS
from app.services.infrastructure_evidence_sources import ensure_sources, resolve_source_ids, summarize_sources
from modules.infrastructure.features.extractor import extract_features
from modules.infrastructure.models import CleanAsn
from tests.infrastructure import test_anomaly as TA
from tests.fakes import FakeClient
from tests.infrastructure.fakes_dns import FakeTransport
from tests.infrastructure.test_analyzer import AT, coll, ip, ok

NOW = lambda: datetime(2026, 12, 12, 11, tzinfo=timezone.utc)


def analyzed(c, history=None):
    return analyze(c, extract_features(c), history=history, now=NOW)


def e2e(history=None):
    t0 = datetime(2026, 12, 12, 9, 30, tzinfo=timezone.utc)
    tick = iter(t0 + timedelta(minutes=i) for i in range(100))
    t = FakeTransport({
        ("example.com", "A"): AddressAnswer(["1.1.1.1", "10.0.0.5"], 300), ("example.com", "AAAA"): DnsNoData("x"),
        ("1.1.1.1.origin.asn.cymru.com", "TXT"): TxtAnswer(['"13335 64501 | 1.1.1.0/24 | AU | apnic | 2011-08-11"'], 14400),
        ("AS13335.asn.cymru.com", "TXT"): TxtAnswer(['"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"'], 86400)})
    col = InfrastructureCollector(t, CymruAsnClient(t, now=lambda: next(tick), sleep=lambda _: None, retry_attempts=1),
                                  retry_attempts=1, sleep=lambda _: None)
    cleaned = clean_collection(col.collect("example.com"))
    an = analyzed(cleaned, [] if history is None else history)
    return cleaned, an, build_evidence(cleaned, an), t0


def by_code(ev, code):
    return [e for e in ev if e.finding_code == code]


def test_every_rule_has_evidence_mapping_with_valid_kinds():
    codes = {r.code for r in RULES} | {r.code for r in ANOMALY_RULES} | {"NO_BASELINE"}
    assert codes <= set(EVIDENCE_KINDS), codes - set(EVIDENCE_KINDS)
    assert set(EVIDENCE_KINDS) <= codes                                   # eski/yetim kayıt yok
    kinds = {k for ks in EVIDENCE_KINDS.values() for k in ks}
    assert all(callable(getattr(_Builder, k)) for k in kinds)


def test_end_to_end_provenance_source_entity_time():
    cleaned, an, ev, t0 = e2e()
    assert {f.code for f in an.findings} >= {"INFRA_PROFILE", "NON_GLOBAL_IP_IN_PUBLIC_DNS", "MULTI_ORIGIN_ASN", "MULTIPLE_ASNS", "NO_BASELINE"}
    for f in an.findings:
        assert by_code(ev, f.code), f.code                                # her bulgunun kanıtı var
    ng = by_code(ev, "NON_GLOBAL_IP_IN_PUBLIC_DNS")
    assert len(ng) == 1 and (ng[0].source_code, ng[0].entity, ng[0].severity) == (DNS, "10.0.0.5", "low")
    assert ng[0].raw == {"query": "example.com", "type": "A", "answer": "10.0.0.5", "ttl": 300, "address_category": "private"}
    assert ng[0].observed_at == cleaned.collected_at and ng[0].collected_at == an.analyzed_at
    mo = by_code(ev, "MULTI_ORIGIN_ASN")[0]
    assert (mo.source_code, mo.entity) == (CYMRU, "1.1.1.1")
    assert mo.raw["query_name"] == "1.1.1.1.origin.asn.cymru.com" and mo.raw["origin_asns"] == [13335, 64501]
    assert mo.raw["txt"] == ["13335 64501 | 1.1.1.0/24 | AU | apnic | 2011-08-11"]
    assert mo.raw["as_txt"] == "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"
    assert mo.observed_at == t0 and mo.observed_at != mo.collected_at     # ASN gözlem zamanı özgün sorgu zamanı


def test_asn_evidence_uses_primary_asn_name_only():
    _, _, ev, _ = e2e()
    asn = {e.entity: e for e in by_code(ev, "MULTIPLE_ASNS")}
    assert set(asn) == {"AS13335", "AS64501"}
    assert "CLOUDFLARENET" in asn["AS13335"].description and "CLOUDFLARENET" not in asn["AS64501"].description
    assert asn["AS64501"].raw["as_name"] is None and asn["AS64501"].raw["as_txt"] is None


def test_profile_has_domain_and_asn_evidence():
    _, _, ev, _ = e2e()
    prof = by_code(ev, "INFRA_PROFILE")
    assert {(e.source_code, e.entity) for e in prof} == {(DNS, "example.com"), (CYMRU, "AS13335"), (CYMRU, "AS64501")}
    assert "2 IPv4 ve 0 IPv6" in next(e for e in prof if e.entity == "example.com").description


def test_evidence_valid_serializable_and_minimal():
    _, _, ev, _ = e2e()
    codes = {d["code"] for d in SOURCE_DEFINITIONS}
    for e in ev:
        assert e.source_code in codes and e.severity in SEVERITIES and e.description and e.entity
        assert len(json.dumps(e.raw, default=str)) < 2000                   # minimum ham veri
        json.dumps(e.to_row(), default=str)


def test_no_baseline_and_baseline_evidence():
    _, _, ev, _ = e2e()
    nb = by_code(ev, "NO_BASELINE")[0]
    assert (nb.source_code, nb.severity, nb.raw) == (HISTORY, "info", {"usable_snapshots": 0})
    base = TA.hist(TA.snap_cleaned({"1.1.1.1": 13335}, hours_ago=6))
    cur = TA.cur({"8.8.8.8": 15169})
    ev2 = build_evidence(cur, analyzed(cur, base))
    b = [e for e in by_code(ev2, "ASN_SET_REPLACED") if e.source_code == HISTORY][0]
    assert b.severity == "info" and b.observed_at == TA.NOW - timedelta(hours=6) and b.entity == "example.com"
    assert b.raw["baseline_analysis_id"] == "A0" and b.raw["baseline_asns"] == [13335] and b.raw["current_asns"] == [15169]
    cur_asn = [e for e in by_code(ev2, "ASN_SET_REPLACED") if e.source_code == CYMRU]
    assert [e.entity for e in cur_asn] == ["AS15169"] and cur_asn[0].severity == "low"   # kaldırılan ASN için güncel kanıt yok


def test_ip_cap_with_omission_marker():
    ips = [ip(f"1.1.1.{i}", ttl=30) for i in range(1, 13)]
    asns = [ok(f"1.1.1.{i}", prefix="1.1.1.0/24") for i in range(1, 13)]
    c = coll(ips, asns)
    ev = by_code(build_evidence(c, analyzed(c)), "SHORT_DNS_TTL")
    assert len(ev) == 11 and ev[-1].raw == {"omitted": 2} and "2 ek kanıt" in ev[-1].description
    assert len(by_code(build_evidence(c, analyzed(c), max_per_finding=20), "SHORT_DNS_TTL")) == 12


def test_failed_lookup_evidence_contains_error_not_guess():
    c = coll([ip("8.8.8.8")], [CleanAsn("8.8.8.8", "error", AT, query_name="8.8.8.8.origin.asn.cymru.com",
                                        error_message="timeout: x", missing_fields=["asn"])])
    ev = by_code(build_evidence(c, analyzed(c)), "ASN_LOOKUP_FAILED")
    asn = [e for e in ev if e.source_code == CYMRU][0]
    assert asn.raw == {"query_name": "8.8.8.8.origin.asn.cymru.com", "lookup_status": "error", "message": "timeout: x"}
    assert "başarısız" in asn.description


def test_dns_failure_domain_evidence_includes_errors():
    from modules.infrastructure.models import CollectionIssue
    c = coll([], [], status="error", issues=[CollectionIssue("collection", "example.com", "timeout", "A: zaman aşımı")])
    e = by_code(build_evidence(c, analyzed(c)), "DNS_RESOLUTION_ERROR")[0]
    assert e.source_code == DNS and e.raw["errors"] == [{"type": "timeout", "message": "A: zaman aşımı"}]


def test_summarize_sources():
    _, _, ev, t0 = e2e()
    s = {x["source_code"]: x for x in summarize_sources([e.to_row() for e in ev])}
    assert set(s) == {DNS, CYMRU, HISTORY}
    assert s[CYMRU]["first_observed_at"] == t0.isoformat() and s[CYMRU]["entity_count"] >= 2
    assert s[DNS]["evidence_count"] >= 3 and s[HISTORY]["evidence_count"] == 1
    assert summarize_sources([]) == []


TABLES = ["evidence_sources", "analyses", "findings", "evidence"]


def test_source_registry_idempotent_and_resolve_error():
    c = FakeClient(TABLES)
    ids = ensure_sources(c)
    assert set(ids) == {DNS, CYMRU, HISTORY} and ensure_sources(c) == ids
    assert len(EvidenceSourceRepository(c).list_all()) == 3
    assert resolve_source_ids(c) == ids
    try:
        resolve_source_ids(FakeClient(TABLES)); raised = False
    except LookupError as exc:
        raised = "012" in str(exc)
    assert raised


def test_save_evidence_links_findings_and_sources():
    c = FakeClient(TABLES)
    ids = ensure_sources(c)
    a = AnalysisRepository(c).create("example.com")
    cleaned, an, ev, _ = e2e()
    rows = save_findings(c, a["id"], an)
    assert save_evidence(c, a["id"], ev, rows) == len(ev)
    stored = c.store["evidence"]
    fid = {r["code"]: r["id"] for r in rows}
    assert all(r["analysis_id"] == a["id"] and r["finding_id"] in fid.values() for r in stored)
    ng = EvidenceRepository(c).list_for_finding(fid["NON_GLOBAL_IP_IN_PUBLIC_DNS"])
    assert len(ng) == 1 and ng[0]["source_id"] == ids[DNS] and ng[0]["entity"] == "10.0.0.5"
    assert ng[0]["observed_at"] == cleaned.collected_at.isoformat() and ng[0]["collected_at"] == an.analyzed_at.isoformat()
    assert ng[0]["raw"]["answer"] == "10.0.0.5" and ng[0]["severity"] == "low"
    from dataclasses import replace
    bad = replace(ev[0], finding_code="YOK")
    try:
        save_evidence(c, a["id"], [bad], rows); raised = False
    except LookupError:
        raised = True
    assert raised
