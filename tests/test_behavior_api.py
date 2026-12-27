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
def client():
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[require_api_key] = lambda: None
    with TestClient(app) as test_client:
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
    assert "risk_score" not in payload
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
    assert payload["collection_error"] == "ConnectError: test transport failure"
    assert payload["normalized_data"]["status_code"] is None
    assert any(item["category"] == "data_quality" for item in payload["analysis"]["findings"])


def test_behavior_router_uses_the_existing_shared_api_key_dependency():
    assert any(dependency.dependency is require_api_key for dependency in router.dependencies)
