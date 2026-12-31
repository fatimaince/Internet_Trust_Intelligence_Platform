"""HTTP katmanı testleri (FastAPI TestClient). Bu dosya fastapi/httpx gerektirir; yoksa atlanır.
TestClient, arka plan görevlerini yanıt dönmeden önce tamamlar; bu yüzden POST /analyze sonrası GET sonucu hazırdır."""
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from app.api.deps import get_app_settings, get_collector, get_db  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.database.repositories import AnalysisRepository  # noqa: E402
from app.main import create_app  # noqa: E402
from app.schemas.integration import ModuleResult  # noqa: E402
from tests.fakes import FakeClient  # noqa: E402
from tests.integration.test_analysis_service import TABLES, good  # noqa: E402

KEY = "test-key-1234567890abcdef"
H = {"X-API-Key": KEY}
BASE = "/api/infrastructure"


def make(**settings_kw):
    db = FakeClient(TABLES)
    app = create_app()
    settings = Settings(api_key=settings_kw.pop("api_key", KEY), _env_file=None, **settings_kw)
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_collector] = lambda: good()
    app.dependency_overrides[get_app_settings] = lambda: settings
    return TestClient(app, raise_server_exceptions=False), db


def run_one(client):
    r = client.post(f"{BASE}/analyze", json={"domain": "example.com"}, headers=H)
    assert r.status_code == 202, r.text
    return r.json()["analysis_id"]


def err(r):
    return r.json()["error"]["code"]


def test_health_is_public():
    c, _ = make()
    assert c.get("/health").status_code == 200


def test_authentication():
    c, _ = make()
    r = c.post(f"{BASE}/analyze", json={"domain": "example.com"})
    assert r.status_code == 401 and err(r) == "missing_api_key"
    r = c.post(f"{BASE}/analyze", json={"domain": "example.com"}, headers={"X-API-Key": "yanlis"})
    assert r.status_code == 401 and err(r) == "invalid_api_key" and KEY not in r.text
    assert c.get(f"{BASE}/analyses", headers=H).status_code == 200
    unconfigured, _ = make(api_key="")
    r = unconfigured.get(f"{BASE}/analyses", headers=H)
    assert r.status_code == 503 and err(r) == "authentication_not_configured"      # fail-closed


def test_validation_errors_use_envelope():
    c, _ = make()
    r = c.post(f"{BASE}/analyze", json={"domain": "http://x.com"}, headers=H)
    assert r.status_code == 422 and err(r) == "invalid_domain"
    r = c.post(f"{BASE}/analyze", json={}, headers=H)
    assert r.status_code == 422 and err(r) == "validation_error" and r.json()["error"]["details"]
    assert err(c.get(f"{BASE}/nope", headers=H)) == "http_404"
    assert c.get(f"{BASE}/analyses/not-a-uuid", headers=H).status_code == 422
    assert c.get(f"{BASE}/analyses?limit=0", headers=H).status_code == 422


def test_analyze_then_poll_result():
    c, _ = make()
    r = c.post(f"{BASE}/analyze", json={"domain": " Example.COM "}, headers=H)
    body = r.json()
    assert r.status_code == 202 and body["domain"] == "example.com" and body["reused"] is False
    assert r.headers["location"] == body["links"]["self"]
    v = c.get(body["links"]["self"], headers=H).json()
    assert v["status"] == "completed" and v["risk"]["score"] == 10.0 and v["risk"]["level"] == "low"
    assert v["confidence"]["score"] is not None and "score_breakdown" not in v
    full = c.get(f"{body['links']['self']}?include=breakdown,features", headers=H).json()
    assert full["score_breakdown"]["risk"]["contributions"] and full["features"]["ip"]["count_total"] == 2
    assert c.get(f"{body['links']['self']}?include=bogus", headers=H).json()["error"]["code"] == "invalid_include"


def test_inflight_reuse_and_capacity():
    c, db = make()
    pend = AnalysisRepository(db).create("pending.com", module="infrastructure")
    r = c.post(f"{BASE}/analyze", json={"domain": "pending.com"}, headers=H)
    assert r.status_code == 202 and r.json()["reused"] is True and r.json()["analysis_id"] == pend["id"]
    c2, db2 = make(max_concurrent_analyses=1)
    AnalysisRepository(db2).create("other.com", module="infrastructure")
    r = c2.post(f"{BASE}/analyze", json={"domain": "new.com"}, headers=H)
    assert r.status_code == 429 and err(r) == "too_many_active_analyses" and r.headers["retry-after"] == "30"


def test_not_found_and_not_ready():
    c, db = make()
    assert c.get(f"{BASE}/analyses/00000000-0000-4000-8000-000000000000", headers=H).status_code == 404
    pend = AnalysisRepository(db).create("pending.com", module="infrastructure")
    for sub in ("findings", "evidence", "network", "module-result"):
        r = c.get(f"{BASE}/analyses/{pend['id']}/{sub}", headers=H)
        assert r.status_code == 409 and err(r) == "analysis_not_ready", sub
    assert c.get(f"{BASE}/analyses/{pend['id']}", headers=H).json()["status"] == "pending"


def test_findings_filters():
    c, _ = make()
    aid = run_one(c)
    allf = c.get(f"{BASE}/analyses/{aid}/findings", headers=H).json()
    assert {f["code"] for f in allf} >= {"INFRA_PROFILE", "NON_GLOBAL_IP_IN_PUBLIC_DNS"}
    low = c.get(f"{BASE}/analyses/{aid}/findings?severity=low", headers=H).json()
    assert [f["code"] for f in low] == ["NON_GLOBAL_IP_IN_PUBLIC_DNS"] and low[0]["affected"] == ["10.0.0.5"]
    assert c.get(f"{BASE}/analyses/{aid}/findings?anomalies_only=true", headers=H).json() == []
    assert c.get(f"{BASE}/analyses/{aid}/findings?severity=urgent", headers=H).status_code == 422
    assert c.get(f"{BASE}/analyses/{aid}/findings?category=indicator", headers=H).json()[0]["category"] == "indicator"


def test_evidence_network_and_module_result():
    c, _ = make()
    aid = run_one(c)
    fid = next(f["id"] for f in c.get(f"{BASE}/analyses/{aid}/findings", headers=H).json()
               if f["code"] == "NON_GLOBAL_IP_IN_PUBLIC_DNS")
    ev = c.get(f"{BASE}/analyses/{aid}/evidence?finding_id={fid}", headers=H).json()
    assert len(ev["items"]) == 1 and ev["items"][0]["source"] == "dns" and ev["items"][0]["raw"]["answer"] == "10.0.0.5"
    assert {s["source_code"] for s in ev["source_summary"]} == {"dns"}
    assert c.get(f"{BASE}/analyses/{aid}/evidence?source=bogus", headers=H).status_code == 422
    net = c.get(f"{BASE}/analyses/{aid}/network", headers=H).json()
    assert [n["ip"] for n in net] == ["1.1.1.1", "10.0.0.5"] and net[0]["asn"]["asn"] == 13335
    assert "registry_country_code" in net[0]["asn"]
    m = c.get(f"{BASE}/analyses/{aid}/module-result", headers=H).json()
    ModuleResult.model_validate(m)                                   # ortak sistem sözleşmesine uyuyor
    assert m["risk_score"] == 10.0 and m["confidence_score"] is not None and m["module"] == "infrastructure"


def test_history_listing():
    c, _ = make()
    run_one(c)
    AnalysisRepository(c.app.dependency_overrides[get_db]()).create("other.com", module="infrastructure")
    assert len(c.get(f"{BASE}/analyses", headers=H).json()) == 2
    only = c.get(f"{BASE}/analyses?domain=Example.com", headers=H).json()
    assert [a["domain"] for a in only] == ["example.com"]
    assert c.get(f"{BASE}/analyses?domain=http://x", headers=H).status_code == 422
