"""Domain düzeltmeleri, sistem akışı ve toplama performansı testleri."""
import time
from uuid import uuid4

from fastapi.testclient import TestClient

from app.api import domain as domain_api
from app.api.deps import get_db, require_api_key
from app.core.config import Settings
from app.main import app
from app.services import orchestrator
from modules.domain.collector import DomainCollector
from modules.domain.providers.base import ProviderResult
from tests.fakes import FakeClient

SOURCES = ("rdap", "dns", "tls", "certificate_transparency")


class Provider:
    def __init__(self, source, success, delay=0.0):
        self.source, self.success, self.delay = source, success, delay

    def collect(self, domain):
        time.sleep(self.delay)
        return ProviderResult(source=self.source, success=self.success, data={},
                              error=None if self.success else "kapalı")


def collector(ok=(), delay=0.0):
    p = [Provider(s, s in ok, delay) for s in SOURCES]
    return DomainCollector(*p)


def test_providers_run_in_parallel():
    start = time.perf_counter()
    result = collector(ok=SOURCES[3:], delay=0.3).collect("example.com", str(uuid4()))
    assert time.perf_counter() - start < 0.9  # sırayla olsaydı en az 1.2 sn
    assert result["envelope"]["collection_status"] == "partial"


def test_detail_endpoint_is_isolated_and_returns_breakdown(monkeypatch):
    row = {"id": str(uuid4()), "domain": "example.com", "status": "completed",
           "created_at": "2027-01-01T00:00:00+00:00", "score_breakdown": {"k": 1}}
    calls = []

    class Repo:
        def __init__(self, client):
            pass

        def get_for_module(self, analysis_id, module):
            calls.append(module)
            return row

    monkeypatch.setattr(domain_api, "AnalysisRepository", Repo)
    app.dependency_overrides[get_db] = lambda: object()
    app.dependency_overrides[require_api_key] = lambda: None
    try:
        response = TestClient(app).get(
            f"/api/domain/analyses/{row['id']}", params={"include": "breakdown"})
    finally:
        app.dependency_overrides.clear()
    assert calls == ["domain"]
    assert response.json()["score_breakdown"] == {"k": 1}


def test_domain_runs_through_shared_orchestrator(monkeypatch):
    db = FakeClient(["analyses", "findings", "evidence", "evidence_sources"])
    monkeypatch.setattr(orchestrator, "get_supabase", lambda: db)
    monkeypatch.setattr(orchestrator, "get_domain_collector",
                        lambda: collector(ok=("certificate_transparency",)))
    parent = uuid4()
    run = orchestrator._run("domain", "example.com", "example.com", parent, uuid4(),
                            Settings(_env_file=None))
    row = db.store["analyses"][0]
    assert run.assessment_id == parent
    assert (row["status"], run.execution_status) == ("completed", "partial")
    assert row["assessment_status"] in {"assessed", "partial", "not_assessable"}
    assert "dns" in row["data_quality"]["collected"]
