from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import UUID

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.behavior import router
from app.api.deps import get_db, require_api_key
from app.services import behavior_analysis as behavior_service
from app.services.behavior_result import to_behavior_module_result
from modules.behavior import collector, targets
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
    monkeypatch.setattr("app.services.behavior_execution.get_supabase", lambda: db)
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[require_api_key] = lambda: None
    app.dependency_overrides[get_db] = lambda: db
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
    assert shared.confidence_score == result.confidence_score == 100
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
    assert payload["collection_error"] == "collection_failed"
    assert "test transport failure" not in response.text
    assert payload["normalized_data"]["status_code"] is None
    assert any(item["category"] == "data_quality" for item in payload["analysis"]["findings"])


def test_behavior_router_uses_the_existing_shared_api_key_dependency():
    assert any(dependency.dependency is require_api_key for dependency in router.dependencies)


def test_database_outage_preserves_analysis(client, monkeypatch):
    def disconnected():
        raise ConnectionError("secret details")

    monkeypatch.setattr("app.services.behavior_execution.get_supabase", disconnected)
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
    monkeypatch.setattr("app.services.behavior_execution.run_behavior_analysis", lambda *a, **kw: result.model_copy())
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
        assert client.get("/api/behavior/analyses", params={"analysis_id": new_uuid()}, headers=headers).status_code == 401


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


@pytest.fixture
def observed_http(monkeypatch):
    """Keep the real collector, target validation and fake database; replace DNS and I/O."""
    calls = []
    monkeypatch.setattr(targets, "resolve_allowed_addresses", lambda *_: ("8.8.8.8",))

    def install(status, headers):
        @contextmanager
        def stream(self, target, **kwargs):
            calls.append(target.url)
            assert len(calls) == 1, "A rejected Location must never be followed"
            yield httpx.Response(
                status, headers=headers, request=httpx.Request("GET", target.url), content=b"ok"
            )

        monkeypatch.setattr(collector.HttpxPinnedTransport, "stream", stream)
        return calls

    return install


@pytest.mark.parametrize("mime", ["invalid", "text/html; charset=utf-8; charset=ascii"])
def test_bad_mime_preserves_http_without_inventing_html_or_risk(client, observed_http, mime):
    observed_http(200, {"content-type": mime, "strict-transport-security": "max-age=123"})
    response = client.post("/api/behavior/analyze", json={"target": "https://example.test/"})
    assert response.status_code == 200
    data = response.json()
    assert data["collection_status"] == "partial"
    assert data["collection_error"] == "content_type_invalid"
    assert data["normalized_data"]["content_type"] is None
    assert data["features"]["is_html_content"] is None
    assert data["features"]["has_hsts"] is True
    assert data["risk_score"] is None and not data["risk_contributions"]
    assert data["persistence_status"] == "saved"
    row, = client.db.store["behavior_results"]
    assert row["observation"]["status_code"] == 200
    assert row["risk_score"] is None and row["collection_error"] == "collection_partial"


@pytest.mark.parametrize("location", [
    "ftp://example.test/path?key=hidden", "mailto:hidden@example.test",
    "https://user:hidden@example.test/", "https://[broken",
])
def test_rejected_location_preserves_redirect_without_following(client, observed_http, location):
    calls = observed_http(302, {"location": location})
    response = client.post("/api/behavior/analyze", json={"target": "https://example.test/"})
    assert response.status_code == 200
    assert calls == ["https://example.test/"]
    data = response.json()
    assert "hidden" not in response.text
    assert data["collection_status"] == "partial"
    assert data["risk_score"] is None
    assert data["normalized_data"]["redirect_chain"] == [
        {"from": calls[0], "to": "[blocked]", "status_code": 302}
    ]
    assert data["features"]["has_https_downgrade"] is None
    assert data["persistence_status"] == "saved"
    row, = client.db.store["behavior_results"]
    assert row["observation"]["redirect_count"] == 1
    assert row["observation"]["status_code"] == 302


def test_urls_redacted_after_analysis_including_evidence(client, monkeypatch):
    target = "https://example.test/go?token=hidden1#hidden2"
    destination = "https://example.test/go?ticket=hidden3#hidden4"

    def collect(value, assessment_id):
        assert value == target
        record = _success_record(value, assessment_id)
        raw = record["raw_data"]
        raw.update(redirect_count=1, redirect_chain=[
            {"from": target, "to": destination, "status_code": 302}
        ], page_title="Visit " + target)
        raw["security_headers"]["csp"] = "report-uri /report?session=hidden5 " + destination
        return record

    monkeypatch.setattr(behavior_service, "collect", collect)
    response = client.post("/api/behavior/analyze", json={"target": target})
    assert response.status_code == 200
    data = response.json()
    assert data["target"] == data["analysis"]["target"] == "https://example.test/go"
    assert data["normalized_data"]["redirect_chain"][0]["to"] == "https://example.test/go"
    assert "hidden" not in response.text
    assert "REDIRECT_REVISIT" not in {item["code"] for item in data["analysis"]["findings"]}
    assert data["risk_score"] == 0 and data["persistence_status"] == "saved"

    result = behavior_service.run_behavior_analysis(target)
    result.analysis.findings[0].details["links"] = [{"url": destination}]
    result.analysis.findings[0].basis.append({"value": target})
    for source in (result, result.analysis):
        shared = to_behavior_module_result(source)
        assert shared.entity == "https://example.test/go"
        assert "hidden" not in shared.model_dump_json()
    assert result.target == target


def test_real_collector_failure_does_not_echo_request_or_exception(client, monkeypatch):
    monkeypatch.setattr(targets, "resolve_allowed_addresses", lambda *_: ("8.8.8.8",))

    def fail(*args, **kwargs):
        raise httpx.ConnectError("hidden connection details")

    monkeypatch.setattr(collector.HttpxPinnedTransport, "stream", fail)
    response = client.post("/api/behavior/analyze", json={
        "target": "https://example.test/path?token=hidden#hidden"
    })
    assert response.status_code == 200
    assert "hidden" not in response.text and "ConnectError" not in response.text
    assert response.json()["collection_error"] == "collection_failed"
    assert response.json()["persistence_status"] == "saved"


def test_invalid_credentials_are_not_echoed(client):
    response = client.post("/api/behavior/analyze", json={
        "target": "https://hidden:password@example.test/path?token=hidden#hidden"
    })
    assert response.status_code == 200
    assert "hidden" not in response.text and "password" not in response.text
    assert response.json()["collection_status"] == "failed"


def test_partial_with_bad_mime_survives_save_failure(client, observed_http):
    observed_http(200, {"content-type": "invalid"})
    client.db.store["evidence_sources"].clear()
    response = client.post("/api/behavior/analyze", json={"target": "https://example.test/"})
    data = response.json()
    assert data["persistence_status"] == "failed"
    assert data["normalized_data"]["status_code"] == 200
    assert data["collection_status"] == "partial"
    assert data["risk_score"] is None
    assert not client.db.store["behavior_results"]


@pytest.mark.parametrize(("error", "status", "code"), [
    (ValueError("private-input"), 422, "behavior_analysis_invalid"),
    (RuntimeError("private-error"), 500, "behavior_analysis_failed"),
])
def test_execution_errors_keep_api_contract(client, monkeypatch, error, status, code):
    def fail(target, *, assessment_id):
        raise error

    monkeypatch.setattr("app.api.behavior.execute_behavior", fail)
    response = client.post("/api/behavior/analyze", json={"target": "example.test"})
    assert response.status_code == status
    assert code in response.text and "private-" not in response.text
    assert not client.db.store["behavior_results"]


def test_read_saved_by_either_id_without_new_collection_or_write(client, monkeypatch):
    parent = new_uuid()
    monkeypatch.setattr(behavior_service, "collect", _success_record)
    for host in ("first.test", "second.test"):
        result = client.post("/api/behavior/analyze", json={
            "target": f"https://{host}/private?token=hidden", "assessment_id": parent,
        }).json()
        assert result["persistence_status"] == "saved"
    rows = client.db.store["behavior_results"]
    rows[0]["analyzed_at"] = "2026-12-26T12:00:01+00:00"
    rows[1]["analyzed_at"] = "2026-12-26T12:00:02+00:00"
    monkeypatch.setattr(behavior_service, "collect", lambda *a, **kw: pytest.fail("unexpected HTTP"))
    monkeypatch.setattr("app.api.behavior.execute_behavior", lambda *a, **kw: pytest.fail("unexpected execution"))
    for params, row in [({"analysis_id": rows[0]["analysis_id"]}, rows[0]), ({"assessment_id": parent}, rows[1])]:
        response = client.get("/api/behavior/analyses", params=params)
        assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
        saved = response.json()
        assert saved["analysis_id"] == row["analysis_id"] and saved["assessment_id"] == parent
        assert saved["collection_id"] == row["collection_id"] and saved["target"] == row["target"]
        assert saved["confidence_score"] == row["confidence_score"] == 100
        assert saved["confidence_checks"] == row["confidence_checks"]
        assert saved["risk_score"] == 0 and saved["score_model_version"] == "1.0"
        assert saved["analysis"]["findings"] and saved["normalized_data"] == row["observation"]
        assert all(s not in response.text for s in ("private", "hidden", "source_id", "page_title", "security_headers"))
    assert len(rows) == 2
    rows[0].update(risk_score=None, risk_contributions=None, score_model_version=None)
    rows[0].pop("confidence_score")
    rows[0].pop("confidence_checks")
    legacy = client.get("/api/behavior/analyses", params={"analysis_id": rows[0]["analysis_id"]})
    assert legacy.json()["risk_score"] is legacy.json()["confidence_score"] is None


def test_saved_behavior_requires_one_id_and_handles_read_errors(client, monkeypatch):
    path = "/api/behavior/analyses"
    for params in ({}, {"analysis_id": "bad"}, {"analysis_id": new_uuid(), "assessment_id": new_uuid()}):
        assert client.get(path, params=params).status_code == 422
    for key in ("analysis_id", "assessment_id"):
        assert client.get(path, params={key: new_uuid()}).status_code == 404

    def unavailable(name):
        raise ConnectionError("private-db")

    monkeypatch.setattr(client.db, "table", unavailable)
    response = client.get(path, params={"analysis_id": new_uuid()})
    assert response.status_code == 503 and "private-db" not in response.text


@pytest.mark.parametrize("status", [403, 503])
def test_error_page_scope_and_quoted_hsts(client, observed_http, status):
    calls = observed_http(status, {"strict-transport-security": 'max-age="3600"', "content-type": "text/plain"})
    data = client.post("/api/behavior/analyze", json={"target": "example.test"}).json()
    assert calls == ["https://example.test/"]
    assert data["risk_score"] == 0 and data["features"]["has_hsts"] is True
    finding = next(f for f in data["analysis"]["findings"] if f["code"] == "HTTP_STATUS_OBSERVED")
    assert "hata yanıtı" in finding["rationale"]


def test_certificate_failure_stays_private_and_never_falls_back(client, monkeypatch):
    import ssl

    calls = []
    monkeypatch.setattr(targets, "resolve_allowed_addresses", lambda *_: ("8.8.8.8",))

    def stream(self, target, **kwargs):
        calls.append(target.url)
        raise httpx.ConnectError("hidden") from ssl.SSLCertVerificationError("private-ca")

    monkeypatch.setattr(collector.HttpxPinnedTransport, "stream", stream)
    response = client.post("/api/behavior/analyze", json={"target": "example.test"})
    assert calls == ["https://example.test/"]
    assert response.json()["collection_error"] == "tls_certificate_invalid"
    assert response.json()["risk_score"] is None and "private-ca" not in response.text


@pytest.mark.parametrize("extra", [0, 1])
def test_meta_does_not_supply_http_header_and_truncation_is_explicit(client, monkeypatch, extra):
    monkeypatch.setattr(targets, "resolve_allowed_addresses", lambda *_: ("8.8.8.8",))

    @contextmanager
    def stream(self, target, **kwargs):
        content = b'<meta http-equiv="Content-Security-Policy" content="default-src https:">'
        yield httpx.Response(200, content=content.ljust(collector.MAX_BODY_SIZE + extra),
                             headers={"content-type": "text/html", "strict-transport-security": "max-age=60"},
                             request=httpx.Request("GET", target.url))

    monkeypatch.setattr(collector.HttpxPinnedTransport, "stream", stream)
    data = client.post("/api/behavior/analyze", json={"target": "example.test"}).json()
    assert data["persistence_status"] == "saved" and data["features"]["has_csp"] is False
    assert data["risk_score"] == (None if extra else 5)
    if extra:
        assert data["collection_error"] == "body_limit"
        assert data["features"]["has_page_title"] is None
        assert "HTML_PAGE_TITLE_MISSING" not in {item["code"] for item in data["analysis"]["findings"]}
