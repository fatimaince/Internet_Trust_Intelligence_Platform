from datetime import datetime, timezone
from uuid import UUID

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.behavior import router
from app.api.deps import require_api_key
from app.services import behavior_analysis as behavior_service
from common.envelope import CollectionEnvelope, empty_raw_data, new_uuid


@pytest.fixture
def client(monkeypatch):
    from tests.test_behavior_repository import BehaviorClient
    from tests.fakes import FakeQuery

    class Client(BehaviorClient):
        def table(self, name):
            if name == "evidence_sources":
                return FakeQuery(self.store, name)
            return super().table(name)

    db = Client(["behavior_results", "evidence_sources"])
    db.store["evidence_sources"].append({"id": new_uuid(), "code": "http_observation"})
    monkeypatch.setattr("app.api.behavior.get_supabase", lambda: db)
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[require_api_key] = lambda: None
    with TestClient(app) as test_client:
        test_client.db = db
        yield test_client
    app.dependency_overrides.clear()


def _success_record(target: str, assessment_id: str) -> dict:
    raw = empty_raw_data("behavior")
    raw.update(
        {
            "status_code": 200,
            "response_time_seconds": 0.21,
            "https_enabled": True,
            "content_type": "text/html; charset=utf-8",
            "page_title": "Example site",
            "security_headers": {
                "hsts": "max-age=31536000; includeSubDomains",
                "csp": "default-src 'self'",
            },
        }
    )
    return CollectionEnvelope(
        assessment_id=assessment_id,
        module="behavior",
        target=target,
        sources=[],
        collected_at="2026-12-26T12:00:00Z",
        collection_status="success",
        raw_data=raw,
    ).model_dump()


def test_service_uses_caller_assessment_id_and_runs_pipeline(monkeypatch):
    shared_assessment_id = new_uuid()
    calls = {}

    def fake_collect(target, *, assessment_id):
        calls["target"] = target
        calls["assessment_id"] = assessment_id
        return _success_record(target, assessment_id)

    monkeypatch.setattr(behavior_service, "collect", fake_collect)
    result = behavior_service.run_behavior_analysis(
        "https://example.test/", assessment_id=shared_assessment_id
    )

    assert calls == {"target": "https://example.test/", "assessment_id": shared_assessment_id}
    assert result.assessment_id == UUID(shared_assessment_id)
    assert result.collection_id
    assert result.collection_status == "success"
    assert result.normalized_data["content_type"]["media_type"] == "text/html"
    assert result.features["uses_https"] is True
    from app.services.behavior_result import to_behavior_module_result

    shared = to_behavior_module_result(result)
    assert shared.risk_score == result.risk_score == 0
    assert shared.confidence_score is None
    assert shared.findings[0].evidence[0].source == "http_observation"
    assert result.analysis.target == "https://example.test/"
    assert result.analysis.observed_at == datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)


def test_service_generates_assessment_id_when_not_supplied(monkeypatch):
    observed = {}

    def fake_collect(target, *, assessment_id):
        observed["assessment_id"] = assessment_id
        return _success_record(target, assessment_id)

    monkeypatch.setattr(behavior_service, "collect", fake_collect)
    result = behavior_service.run_behavior_analysis("https://example.test/")

    assert UUID(observed["assessment_id"]) == result.assessment_id


def test_behavior_api_returns_module_native_analysis(client, monkeypatch):
    monkeypatch.setattr(
        behavior_service,
        "collect",
        lambda target, *, assessment_id: _success_record(target, assessment_id),
    )
    shared_id = new_uuid()
    response = client.post(
        "/api/behavior/analyze",
        json={"target": "https://example.test/", "assessment_id": shared_id},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["module"] == "behavior"
    assert payload["target"] == "https://example.test/"
    assert payload["assessment_id"] == shared_id
    assert payload["collection_status"] == "success"
    assert payload["risk_score"] == 0
    assert payload["persistence_status"] == "saved"
    row, = client.db.store["behavior_results"]
    assert row["source_id"] == client.db.store["evidence_sources"][0]["id"]
    for key in ("assessment_id", "collection_id", "analysis_id"):
        assert payload[key] == row[key]
    assert payload["features"]["uses_https"] is True
    assert payload["analysis"]["findings"]


def test_behavior_api_rejects_blank_target(client):
    response = client.post("/api/behavior/analyze", json={"target": "   "})
    assert response.status_code == 422


def test_behavior_api_rejects_unknown_request_fields(client):
    response = client.post(
        "/api/behavior/analyze",
        json={"target": "https://example.test/", "risk_score": 100},
    )
    assert response.status_code == 422


def test_behavior_api_rejects_invalid_assessment_id(client):
    response = client.post(
        "/api/behavior/analyze",
        json={"target": "https://example.test/", "assessment_id": "not-a-uuid"},
    )
    assert response.status_code == 422


def test_failed_collection_is_returned_as_data_quality_not_malicious(client, monkeypatch):
    def failed_collect(target, *, assessment_id):
        return CollectionEnvelope(
            assessment_id=assessment_id,
            module="behavior",
            target=target,
            sources=[],
            collected_at="2026-12-26T12:00:00Z",
            collection_status="failed",
            raw_data=empty_raw_data("behavior"),
            error="ConnectError: test transport failure",
        ).model_dump()

    monkeypatch.setattr(behavior_service, "collect", failed_collect)
    response = client.post("/api/behavior/analyze", json={"target": "https://example.test/"})

    assert response.status_code == 200
    payload = response.json()
    assert payload["collection_status"] == "failed"
    assert payload["risk_score"] is None
    assert payload["persistence_status"] == "saved"
    assert client.db.store["behavior_results"][0]["source_id"] is None
    assert payload["collection_error"] == "ConnectError: test transport failure"
    assert payload["normalized_data"]["status_code"] is None
    assert any(item["category"] == "data_quality" for item in payload["analysis"]["findings"])


def test_behavior_router_uses_the_existing_shared_api_key_dependency():
    assert any(dependency.dependency is require_api_key for dependency in router.dependencies)


def test_database_outage_preserves_analysis(client, monkeypatch):
    def disconnected():
        raise ConnectionError("secret details")

    monkeypatch.setattr("app.api.behavior.get_supabase", disconnected)
    monkeypatch.setattr(behavior_service, "collect", _success_record)
    response = client.post("/api/behavior/analyze", json={"target": "example.test"})
    assert response.status_code == 200
    assert response.json()["persistence_status"] == "failed"
    assert response.json()["risk_score"] == 0
    assert response.json()["score_model_version"] == "1.0"
    assert response.json()["analysis_id"] is None
    assert response.json()["normalized_data"]["status_code"] == 200
    assert "secret" not in response.text


def test_replay_and_conflict(client, monkeypatch):
    monkeypatch.setattr(behavior_service, "collect", _success_record)
    result = behavior_service.run_behavior_analysis("example.test")
    monkeypatch.setattr("app.api.behavior.run_behavior_analysis", lambda *a, **kw: result.model_copy())
    for status in ("saved", "saved", "conflict"):
        if status == "conflict":
            client.db.store["behavior_results"][0]["assessment_id"] = new_uuid()
        payload = client.post("/api/behavior/analyze", json={"target": "example.test"}).json()
        assert payload["persistence_status"] == status
        assert len(client.db.store["behavior_results"]) == 1


def test_requires_key_before_collection(client):
    from types import SimpleNamespace
    from app.api.deps import get_app_settings

    del client.app.dependency_overrides[require_api_key]
    client.app.dependency_overrides[get_app_settings] = lambda: SimpleNamespace(api_key="mock")
    for headers in ({}, {"X-API-Key": "wrong"}):
        assert client.post("/api/behavior/analyze", json={"target": "example.test"}, headers=headers).status_code == 401


@pytest.mark.parametrize("https, downgrade, expected", [(True, False, 15), (False, False, 45), (False, True, 55)])
def test_http_risk(client, monkeypatch, https, downgrade, expected):
    def collect(target, assessment_id):
        record = _success_record(target, assessment_id)
        raw = record["raw_data"]
        raw.update(https_enabled=https, security_headers={"hsts": None, "csp": None})
        if downgrade:
            raw.update(redirect_count=1, redirect_chain=[
                {"from": "https://example.test/", "to": "http://example.test/", "status_code": 302}
            ])
        return record

    monkeypatch.setattr(behavior_service, "collect", collect)
    payload = client.post("/api/behavior/analyze", json={"target": "example.test"}).json()
    assert payload["risk_score"] == sum(payload["risk_contributions"].values()) == expected
    assert payload["persistence_status"] == "saved"
    row, = client.db.store["behavior_results"]
    for key in ("risk_score", "risk_contributions", "score_model_version"):
        assert row[key] == payload[key]
    assert row["score_model_version"] == "1.0"


def test_missing_source_and_partial_response(client, monkeypatch):
    def partial(target, assessment_id):
        record = _success_record(target, assessment_id)
        record.update(collection_status="partial", error="incomplete")
        return record

    monkeypatch.setattr(behavior_service, "collect", partial)
    client.db.store["evidence_sources"].clear()
    payload = client.post("/api/behavior/analyze", json={"target": "example.test"}).json()
    assert payload["risk_score"] is None
    assert payload["persistence_status"] == "failed"
    assert not client.db.store["behavior_results"]
