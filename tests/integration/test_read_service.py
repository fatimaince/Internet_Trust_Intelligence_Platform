from app.database.repositories import AnalysisRepository
from app.services.infrastructure_analysis import request_analysis, run_analysis
from app.services import infrastructure_read as rs
from tests.fakes import FakeClient
from tests.integration.test_analysis_service import TABLES, good


def done():
    c = FakeClient(TABLES)
    row = request_analysis(c, "example.com").row
    run_analysis(c, good(), row["id"], "example.com")
    return c, row["id"]


def test_analysis_view_and_includes():
    c, aid = done()
    v = rs.get_analysis_view(c, aid)
    assert v["status"] == "completed" and v["risk"] == {"score": 10.0, "level": "low", "assessment_status": "assessed"}
    assert v["confidence"]["score"] is not None and "bağımsız" in v["summary"]
    assert v["links"]["findings"] == f"/api/infrastructure/analyses/{aid}/findings" and "features" not in v
    full = rs.get_analysis_view(c, aid, ("breakdown", "features"))
    assert full["score_breakdown"]["risk"]["contributions"] and full["features"]["ip"]["count_total"] == 2
    assert rs.get_analysis_view(c, "yok") is None


def test_list_analyses_filter_and_limit():
    c, aid = done()
    request_analysis(c, "other.com")
    assert len(rs.list_analyses(c)) == 2 and [x["domain"] for x in rs.list_analyses(c, domain="other.com")] == ["other.com"]
    assert len(rs.list_analyses(c, limit=1)) == 1


def test_findings_filters_and_order():
    c, aid = done()
    allf = rs.get_findings(c, aid)
    sev = [f["severity"] for f in allf]
    assert sev == sorted(sev, key=lambda s: ["info", "low", "medium", "high", "critical"].index(s), reverse=True)
    low = rs.get_findings(c, aid, severity="low")
    assert [f["code"] for f in low] == ["NON_GLOBAL_IP_IN_PUBLIC_DNS"] and low[0]["affected"] == ["10.0.0.5"] and low[0]["basis"]
    assert all(f["category"] == "characteristic" for f in rs.get_findings(c, aid, category="characteristic"))
    assert rs.get_findings(c, aid, anomalies_only=True) == []
    assert "affected" not in low[0]["details"] and "rationale" in low[0]


def test_evidence_filters_and_source_summary():
    c, aid = done()
    ev = rs.get_evidence(c, aid)
    assert ev["items"] and {i["source"] for i in ev["items"]} <= {"dns", "team_cymru_dns", "analysis_history"}
    assert all(i["finding_code"] for i in ev["items"])
    fid = next(f["id"] for f in rs.get_findings(c, aid) if f["code"] == "NON_GLOBAL_IP_IN_PUBLIC_DNS")
    one = rs.get_evidence(c, aid, finding_id=fid)["items"]
    assert len(one) == 1 and one[0]["entity"] == "10.0.0.5" and one[0]["raw"]["answer"] == "10.0.0.5"
    assert all(i["source"] == "team_cymru_dns" for i in rs.get_evidence(c, aid, source="team_cymru_dns")["items"])
    assert {s["source_code"] for s in ev["source_summary"]} >= {"dns", "team_cymru_dns"}


def test_network_view_merges_ip_and_asn_without_geolocation_claims():
    c, aid = done()
    net = rs.get_network(c, aid)
    assert [n["ip"] for n in net] == ["1.1.1.1", "10.0.0.5"] and net[0]["version"] == 4
    a = net[0]["asn"]
    assert (a["asn"], a["bgp_prefix"], a["registry"], a["registry_country_code"], a["lookup_status"]) == (13335, "1.1.1.0/24", "apnic", "AU", "ok")
    assert net[1]["address_category"] == "private" and net[1]["asn"]["lookup_status"] == "not_found"
    assert not any("country" == k or "location" in k or "geo" in k for n in net for k in (n["asn"] or {}))


def test_module_result_contract_shape():
    c, aid = done()
    row = AnalysisRepository(c).get(aid)
    m = rs.get_module_result(c, row)
    assert m["module"] == "infrastructure" and m["entity"] == "example.com"
    assert m["risk_score"] == 10.0 and m["confidence_score"] is not None and m["analyzed_at"]
    f = next(x for x in m["findings"] if x["code"] == "NON_GLOBAL_IP_IN_PUBLIC_DNS")
    assert set(f) == {"code", "title", "rationale", "severity", "is_anomaly", "evidence"} and len(f["evidence"]) == 1
    assert set(f["evidence"][0]) == {"source", "entity", "observed_at", "description", "severity", "raw"}
    assert all(x["evidence"] for x in m["findings"])
