"""Exercise the shared endpoint with real module pipelines and offline providers."""

from datetime import datetime, timedelta, timezone
from threading import Barrier
from unittest.mock import Mock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api import assessments
from app.api.deps import get_app_settings, get_db
from app.core.config import Settings
from app.main import create_app
from app.schemas.assessment import AssessmentDetail
from app.services import behavior_analysis, behavior_execution, orchestrator, reputation_analysis
from tests.domain.test_domain_collector import create_collector
from tests.fakes import FakeClient
from tests.integration.test_analysis_service import TABLES, good
from tests.test_behavior_api import _success_record
from tests.test_reputation_analysis_service import provider

PATH = "/api/assessments"
KEY = {"X-API-Key": "mock-service-key"}
URL = "https://EXAMPLE.com/private-path?ref=private-query#private-fragment"


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    db = FakeClient([*TABLES, "behavior_results", "assessment_records", "assessment_module_runs", "reputation_results", "assessment_reservations"])
    db.store["evidence_sources"].append({"code": "http_observation", "id": str(uuid4())})
    monkeypatch.setattr(orchestrator, "get_supabase", lambda: db)
    monkeypatch.setattr(behavior_execution, "get_supabase", lambda: db)
    domain = Mock(wraps=create_collector())
    infra = Mock(wraps=good())
    http = Mock(side_effect=_success_record)
    reputation = provider("virustotal")
    monkeypatch.setattr(orchestrator, "get_domain_collector", lambda: domain)
    monkeypatch.setattr(orchestrator, "get_collector", lambda: infra)
    monkeypatch.setattr(behavior_analysis, "collect", http)
    monkeypatch.setattr(reputation_analysis, "build_providers", lambda: [reputation])
    app = create_app()
    app.dependency_overrides[get_app_settings] = lambda: Settings(api_key=KEY["X-API-Key"], _env_file=None)
    app.dependency_overrides[get_db] = lambda: db
    with TestClient(app) as api:
        api.db = db
        api.calls = (domain.collect, infra.collect, http, reputation.lookup)
        yield api


def test_parallel_shared_run_replay_and_privacy(client, monkeypatch):
    barrier = Barrier(4, timeout=15)
    original = orchestrator._run

    def synchronized(*args):
        barrier.wait()
        return original(*args)

    monkeypatch.setattr(orchestrator, "_run", synchronized)
    body = {"target": URL, "idempotency_key": str(uuid4())}
    response = client.post(PATH, headers=KEY, json=body)
    assert response.status_code == 200
    detail = AssessmentDetail.model_validate_json(response.content)
    assert detail.status == "completed", {
        "assessment_status": detail.status,
        "modules": [
            {
                "module": run.module,
                "execution_status": run.execution_status,
                "collection_status": run.collection_status,
                "error_code": run.error_code,
                "data_quality": run.data_quality,
            }
            for run in detail.modules
        ],
        "domain_analysis_records": [
            {
                "status": row.get("status"),
                "error_message": row.get("error_message"),
                "module": row.get("module"),
                "domain": row.get("domain"),
            }
            for row in client.db.store.get("analyses", [])
            if row.get("module") == "domain"
        ],
    }
    assert detail.display_target == "example.com" and detail.target_type == "url"
    assert detail.trust.status == "calculated"
    assert detail.trust.risk_score is not None
    assert detail.trust.trust_score == 100 - detail.trust.risk_score
    assert detail.trust.score_model_version == "1.2.0"
    assert not any(s in response.text for s in ("private-", "raw_data", body["idempotency_key"]))
    domain, infra, behavior, reputation = detail.modules
    assert [r.module for r in detail.modules] == ["domain", "infrastructure", "behavior", "reputation"]
    assert all(r.assessment_id == detail.assessment_id and r.collection_ids for r in detail.modules)
    assert domain.analysis_id and infra.analysis_id and behavior.analysis_id
    assert infra.evidence_ids and infra.finding_ids
    assert behavior.risk_score == 0 and behavior.confidence_score == 100
    assert reputation.persistence_status == "saved" and reputation.analysis_id
    assert not reputation.evidence_ids
    assert len(client.db.store["reputation_results"]) == 1
    rep_record = client.db.store["reputation_results"][0]
    assert rep_record["target_host"] == "example.com"
    assert "private" not in str(rep_record)
    assert "private-path" not in str(rep_record)
    assert client.post(PATH, headers=KEY, json=body).json() == response.json()
    assert client.post(PATH, headers=KEY, json={**body, "target": "example.org"}).status_code == 409
    for call in client.calls:
        call.assert_called_once()
    client.calls[0].assert_called_once_with("example.com", assessment_id=str(detail.assessment_id))
    client.calls[2].assert_called_once_with(
        "https://example.com/private-path?ref=private-query", assessment_id=str(detail.assessment_id),
    )
    assert len(client.db.store["analyses"]) == 2
    assert len(client.db.store["behavior_results"]) == 1
    assert len(client.db.store["assessment_records"]) == 1
    assert len(client.db.store["assessment_module_runs"]) == 4
    stored = client.db.store["assessment_records"][0]
    assert stored["display_target"] == "example.com"
    assert all("private" not in str(row) for row in [stored, *client.db.store["assessment_module_runs"]])
    detail_url = f"{PATH}/{detail.assessment_id}"
    fetched = client.get(detail_url, headers=KEY)
    assert fetched.status_code == 200
    assert fetched.json()["assessment_id"] == str(detail.assessment_id)
    saved_behavior = next(row for row in fetched.json()["modules"] if row["module"] == "behavior")
    assert saved_behavior["confidence_score"] == behavior.confidence_score
    assert {row["module"] for row in fetched.json()["modules"]} == {"domain", "infrastructure", "behavior", "reputation"}
    history = client.get(PATH, headers=KEY, params={"limit": 10})
    assert history.status_code == 200 and len(history.json()) == 1
    assert history.json()[0]["assessment_id"] == str(detail.assessment_id)


def test_failure_and_timeout_keep_other_runs(client, monkeypatch):
    monkeypatch.setattr(orchestrator, "execute_infrastructure", Mock(side_effect=TimeoutError("secret")))
    monkeypatch.setattr(orchestrator, "run_reputation_analysis", Mock(side_effect=RuntimeError("secret")))
    response = client.post(PATH, headers=KEY, json={"target": "example.com"})
    detail = AssessmentDetail.model_validate_json(response.content)
    assert detail.status == "partial" and detail.target_type == "domain"
    domain, infra, behavior, reputation = detail.modules
    assert domain.analysis_id and behavior.risk_score == 0
    assert infra.execution_status == "timed_out" and reputation.error_code == "analysis_failed"
    assert all(not r.collection_ids and r.risk_score is None for r in (infra, reputation))
    assert "secret" not in response.text


def test_all_failed_and_no_false_scores(client, monkeypatch):
    for name in ("get_supabase", "execute_behavior_assessment", "run_reputation_analysis"):
        monkeypatch.setattr(orchestrator, name, Mock(side_effect=RuntimeError("secret")))
    detail = client.post(PATH, headers=KEY, json={"target": "example.com"}).json()
    assert detail["status"] == "failed" and len(detail["modules"]) == 4
    assert all(r["risk_score"] is None and not r["evidence_ids"] for r in detail["modules"])


def test_no_duplicate_or_foreign_active_analysis(client):
    for module in ("domain", "infrastructure"):
        client.db.table("analyses").insert({"domain": "example.com", "status": "pending", "module": module}).execute()
    detail = client.post(PATH, headers=KEY, json={"target": "example.com"}).json()
    assert detail["status"] == "partial"
    domain, infra = detail["modules"][:2]
    assert domain["execution_status"] == "skipped" and domain["analysis_id"] is None
    client.calls[0].assert_not_called()
    rows = client.db.store["analyses"]
    assert all(row["status"] == "pending" for row in rows[:2])
    # The Infrastructure adapter can decline reuse or start one isolated run.
    if infra["execution_status"] == "skipped":
        assert infra["analysis_id"] is None and len(rows) == 2
        client.calls[1].assert_not_called()
    else:
        assert infra["execution_status"] == "completed" and len(rows) == 3
        assert infra["analysis_id"] == str(rows[2]["id"])
        assert infra["analysis_id"] not in {str(row["id"]) for row in rows[:2]}
        client.calls[1].assert_called_once()


def test_reject_before_execution(client, monkeypatch):
    body = {"target": URL}
    assert client.post(PATH, json=body).status_code == 401
    for bad in ("localhost", "127.0.0.1", "https://user:password@example.com", "https://example.com:9090"):
        assert client.post(PATH, headers=KEY, json={"target": bad}).status_code == 422
    client.db.store["assessment_reservations"].append({
        "reservation_id": str(uuid4()), "target_host": "example.com",
        "idempotency_key": None, "fingerprint": "0" * 64, "state": "running",
        "assessment_id": None, "lease_until": datetime.now(timezone.utc) + timedelta(minutes=30),
        "replay_until": None,
    })
    assert client.post(PATH, headers=KEY, json=body).status_code == 409
    for call in client.calls:
        call.assert_not_called()
