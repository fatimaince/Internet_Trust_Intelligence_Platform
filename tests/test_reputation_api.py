"""Paket 2: gerçek FastAPI bağımlılıkları ve kontrollü servis sınırı."""

import asyncio
import inspect
import logging
import os
import selectors
import socket
import sqlite3
import subprocess
import sys
from importlib import import_module
from importlib.util import find_spec
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, create_autospec
from uuid import UUID

import dotenv
import httpx
import pytest
import requests
from fastapi import FastAPI

PATH = "/api/reputation/analyze"
KEY = "SyntheticAcceptedHeader"
WRONG = "SyntheticRejectedHeader"
PRIVATE = "SyntheticPrivateMarker"
DETAIL = "SyntheticExceptionMessage"
TARGET = "https://example.test/Pay/Case?q=AbC"
ASSESSMENT = UUID(int=101)
COLLECTION = UUID(int=202)
INSTANT = "2026-01-02T09:30:00Z"


def forbidden(*args, **kwargs):
    pytest.fail("Çevrimdışı test sınırı ihlal edildi", pytrace=False)


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    """Uygulama importlarından önce dış erişimleri kapat, testteki bağları geri al."""
    monkeypatch.setattr(os, "environ", {})
    for owner, names in (
        (socket, "getaddrinfo gethostbyname gethostbyname_ex gethostbyaddr create_connection"),
        (socket.socket, "connect connect_ex sendto"),
        (requests.Session, "__init__ request send"),
        (httpx.HTTPTransport, "handle_request"),
        (httpx.AsyncHTTPTransport, "handle_async_request"),
        (dotenv, "load_dotenv dotenv_values"),
        (dotenv.main, "load_dotenv dotenv_values"),
        (sqlite3, "connect"),
        (sqlite3.dbapi2, "connect"),
        (subprocess, "Popen"),
        (Path, "write_text write_bytes touch mkdir unlink"),
    ):
        for name in names.split():
            monkeypatch.setattr(owner, name, forbidden)

    from pydantic_settings import BaseSettings
    from pydantic_settings.sources import DotEnvSettingsSource

    monkeypatch.setattr(BaseSettings, "__init__", forbidden)
    monkeypatch.setattr(DotEnvSettingsSource, "__call__", forbidden)
    monkeypatch.setattr(logging, "basicConfig", forbidden)

    import app
    import app.api
    import app.services
    import common
    from app.api import deps
    from app.core import config
    from app.database import client
    from common import envelope
    from modules.reputation import collector

    settings = SimpleNamespace(api_key=KEY, app_env="test", app_name="Offline",
                               cors_origin_list=[], supabase_configured=False)
    for owner in (config, deps, client):
        monkeypatch.setattr(owner, "get_settings", lambda: settings)
    for owner, name in (
        (client, "get_supabase"), (deps, "get_supabase"),
        (collector, "save_json"), (collector, "save_record"),
        (common, "save_record"), (envelope, "save_record"),
    ):
        monkeypatch.setattr(owner, name, forbidden)

    from app.services import reputation_analysis as service

    factory = Mock(side_effect=forbidden)
    replace_call(monkeypatch, collector, "build_providers", factory, service)
    monkeypatch.setattr(collector, "PROVIDERS", {})

    # Özellikle app.main.app ve router'ın bağladığı servis taklitleri taşınmasın.
    modules = ((app, "main"), (app.api, "reputation"))
    # İlk importta doğrudan bağlanan get_supabase ve save_record taklitlerini de temizle.
    imported_here = [
        (package, name) for package, name in (
            (app.api, "behavior"), (app.api, "infrastructure"),
            (app.services, "infrastructure_analysis"),
        ) if f"{package.__name__}.{name}" not in sys.modules
    ]
    for package, name in modules:
        monkeypatch.delitem(sys.modules, f"{package.__name__}.{name}", raising=False)
        monkeypatch.delattr(package, name, raising=False)
    try:
        yield SimpleNamespace(settings=settings, factory=factory, service=service)
    finally:
        for package, name in (*modules, *imported_here):
            sys.modules.pop(f"{package.__name__}.{name}", None)
            vars(package).pop(name, None)


def replace_call(monkeypatch, owner, name, replacement, *consumers):
    """Modül importu ve doğrudan işlev importu aynı şekilde gözlemlenir."""
    original = getattr(owner, name)
    for module in consumers:
        for alias, value in vars(module).items():
            if value is original:
                monkeypatch.setattr(module, alias, replacement)
    monkeypatch.setattr(owner, name, replacement)


class MemorySelector(selectors.SelectSelector):
    """ASGI ve işçi thread'leri için yalnızca bellek içi uyandırma."""

    def __init__(self):
        super().__init__()
        self.wakeup = Event()

    def select(self, timeout=None):
        assert not self.get_map(), "ASGI testi dosya tanımlayıcısı beklememeli"
        self.wakeup.wait(timeout)
        self.wakeup.clear()
        return []


class OfflineLoop(asyncio.SelectorEventLoop):
    # Windows'ta asyncio'nun varsayılan socketpair'i bile TCP bağlantısı açar.
    def __init__(self):
        super().__init__(MemorySelector())

    def _make_self_pipe(self):
        pass

    def _write_to_self(self):
        self._selector.wakeup.set()

    def _close_self_pipe(self):
        pass


def request(app, *, body=None, key=KEY, method="POST", path=PATH, content=None):
    async def send():
        headers = {} if key is None else {"X-API-Key": key}
        if content is None:
            kwargs = {"json": {"target": TARGET} if body is None else body}
        else:
            headers["Content-Type"] = "application/json"
            kwargs = {"content": content}
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=True)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver",
                                     trust_env=False) as client:
            return await client.request(method, path, headers=headers, **kwargs)

    with asyncio.Runner(loop_factory=OfflineLoop) as runner:
        return runner.run(send())


def assert_error(response, status, code):
    assert response.status_code == status
    body = response.json()
    assert set(body) == {"error"}
    error = body["error"]
    assert error["code"] == code
    assert isinstance(error["message"], str) and error["message"].strip()
    assert set(error) <= {"code", "message", "details"}


def assert_private(caplog, response=None, *extra):
    output = caplog.text + repr([vars(record) for record in caplog.records])
    if response is not None:
        output += response.text + repr(response.headers)
    for record in caplog.records:
        assert not record.exc_info and not record.exc_text and not record.stack_info
    for marker in (KEY, WRONG, DETAIL, PRIVATE, "Traceback (most recent call last)", *extra):
        assert marker not in output


def response_data(status="success"):
    return {
        "analysis_id": str(UUID(int=303)),
        "assessment_id": str(ASSESSMENT), "collection_id": str(COLLECTION),
        "collection_status": status, "collected_at": INSTANT,
        "rules_version": "1.0.0", "score_model_version": "8.1.2",
        "sources": ["virustotal"], "persistence_status": "not_attempted",
        "error_code": None if status == "success" else f"collection_{status}",
        "module_result": {
            "module": "reputation", "entity": TARGET, "analyzed_at": INSTANT,
            "risk_score": None if status == "failed" else 43.25,
            "confidence_score": 0 if status == "failed" else 67.5,
            "findings": [],
        },
    }


@pytest.fixture
def run(isolated, monkeypatch):
    from app.schemas.reputation import ReputationAnalyzeResponse

    stub = create_autospec(isolated.service.run_reputation_analysis,
                           return_value=ReputationAnalyzeResponse.model_validate(response_data()))
    monkeypatch.setattr(isolated.service, "run_reputation_analysis", stub)
    return stub


def router_app():
    # Eksik ürün kodu bir test başarısızlığıdır. Pytest toplamasını durdurmaz.
    from app.api.errors import register_error_handlers

    assert find_spec("app.api.reputation") is not None, "Reputation router eksik"
    app = FastAPI()
    register_error_handlers(app)
    app.include_router(import_module("app.api.reputation").router)
    return app


@pytest.mark.parametrize("contract", ["post", "sync", "request", "response", "security"])
def test_router_contract(run, contract):
    from app.api.deps import get_app_settings
    from app.schemas.reputation import ReputationAnalyzeRequest, ReputationAnalyzeResponse

    app = router_app()
    document = app.openapi()
    operations = document["paths"][PATH]
    post = operations["post"]
    if contract == "post":
        assert set(operations) == {"post"}
        assert request(app, method="GET").status_code == 405
        run.assert_not_called()
    elif contract == "sync":
        route, = [r for r in import_module("app.api.reputation").router.routes
                  if "POST" in getattr(r, "methods", ()) and r.path == PATH]
        assert not inspect.iscoroutinefunction(inspect.unwrap(route.endpoint))
    elif contract == "security":
        schemes = document["components"]["securitySchemes"]
        assert any(schemes[name].get("name") == "X-API-Key"
                   and schemes[name]["in"] == "header" and schemes[name]["type"] == "apiKey"
                   for rule in post["security"] for name in rule)
        # Yalnızca ayar kaynağı değişir, anahtar kontrolü çalışmaya devam eder.
        app.dependency_overrides[get_app_settings] = lambda: SimpleNamespace(api_key=None)
        assert_error(request(app), 503, "authentication_not_configured")
        run.assert_not_called()
    else:
        node, model = ((post["requestBody"], ReputationAnalyzeRequest) if contract == "request"
                       else (post["responses"]["200"], ReputationAnalyzeResponse))
        schema = node["content"]["application/json"]["schema"]
        assert schema["$ref"].split("/")[-1] == model.__name__


@pytest.mark.parametrize(("configured", "provided", "status", "code"), [
    (KEY, None, 401, "missing_api_key"),
    (KEY, "", 401, "missing_api_key"),
    (KEY, WRONG, 401, "invalid_api_key"),
    (KEY, KEY.lower(), 401, "invalid_api_key"),
    (None, KEY, 503, "authentication_not_configured"),
    ("", None, 503, "authentication_not_configured"),
    (KEY, KEY, 200, None),
])
def test_authentication(isolated, run, configured, provided, status, code):
    isolated.settings.api_key = configured
    response = request(router_app(), key=provided)
    if status == 200:
        assert response.status_code == status
        run.assert_called_once()
    else:
        assert_error(response, status, code)
        run.assert_not_called()
        if status == 401:
            assert response.headers["WWW-Authenticate"] == "ApiKey"


@pytest.mark.parametrize("body", [
    {}, {"target": None}, {"target": ""}, {"target": " \t "}, {"target": "x" * 2049},
    {"target": 42}, {"target": []}, {"target": TARGET, "assessment_id": "invalid"},
    {"target": TARGET, "providers": []}, {"target": TARGET, "collection_id": str(COLLECTION)},
    [{"target": TARGET}], "malformed",
], ids=["missing", "null", "empty", "blank", "length", "number", "array", "uuid",
        "providers", "collection-id", "non-object", "malformed-json"])
def test_invalid_body_never_reaches_service(run, body):
    response = request(router_app(), body=body, content=b'{"target":' if body == "malformed" else None)
    assert_error(response, 422, "validation_error")
    run.assert_not_called()


@pytest.mark.parametrize(("target", "fields"), [
    ("example.test", {}), ("8.8.8.8", {"assessment_id": None}),
    ("2606:4700:4700::1111", {"assessment_id": str(ASSESSMENT)}),
    (TARGET, {}), (TARGET + "#KeepCase", {"assessment_id": str(ASSESSMENT)}),
])
def test_service_receives_plain_target_and_optional_uuid(isolated, run, target, fields):
    response = request(router_app(), body={"target": target, **fields})
    assert response.status_code == 200
    run.assert_called_once()
    args, kwargs = run.call_args
    assert (args or (kwargs.get("target"),)) == (target,)
    assert kwargs.get("assessment_id") == (ASSESSMENT if fields.get("assessment_id") else None)
    assert kwargs.get("providers") is None
    isolated.factory.assert_not_called()


@pytest.mark.parametrize("status", ["success", "partial", "failed"])
@pytest.mark.parametrize("check", ["envelope", "result"])
def test_collection_is_http_200(run, status, check):
    from app.schemas.reputation import ReputationAnalyzeResponse

    data = response_data(status)
    run.return_value = ReputationAnalyzeResponse.model_validate(data)
    response = request(router_app(), body={"target": TARGET, "assessment_id": str(ASSESSMENT)})
    assert response.status_code == 200
    payload = response.json()
    if check == "envelope":
        assert set(payload) == set(data)
        for key in data.keys() - {"module_result", "collected_at"}:
            assert payload[key] == data[key]
        assert ReputationAnalyzeResponse.model_validate(payload).collected_at == run.return_value.collected_at
    else:
        assert set(payload["module_result"]) == set(data["module_result"])
        assert ReputationAnalyzeResponse.model_validate(payload).module_result == run.return_value.module_result
    run.assert_called_once()


@pytest.mark.parametrize("failure", ["target", "value", "runtime", "type", "validation", "response"])
def test_error_mapping(run, failure, caplog):
    from modules.reputation.targets import InvalidTarget
    from app.schemas.reputation import ReputationAnalyzeResponse
    from pydantic import ValidationError

    if failure == "response":
        run.return_value = {"unexpected": DETAIL}
    elif failure == "validation":
        with pytest.raises(ValidationError) as caught:
            ReputationAnalyzeResponse.model_validate({"unexpected": DETAIL})
        run.side_effect = caught.value
    else:
        errors = {"target": InvalidTarget, "value": ValueError, "runtime": RuntimeError, "type": TypeError}
        run.side_effect = errors[failure](DETAIL)
    with caplog.at_level(logging.DEBUG):
        response = request(router_app())
    if failure == "target":
        assert_error(response, 422, "invalid_target")
    else:
        assert_error(response, 500, "internal_error")
    run.assert_called_once()
    assert_private(caplog, response, TARGET)


@pytest.mark.parametrize(("case", "status", "code"), [
    ("extra-name", 422, "validation_error"), ("invalid-uuid", 422, "validation_error"),
    ("invalid-json", 422, "validation_error"), ("header", 401, "invalid_api_key"),
    ("target", 422, "invalid_target"), ("internal", 500, "internal_error"),
    ("success", 200, None),
])
def test_sensitive_inputs_and_exceptions_stay_private(run, caplog, case, status, code):
    from modules.reputation.targets import InvalidTarget

    body = {"target": f"{TARGET}#{PRIVATE}"}
    if case == "extra-name":
        body[PRIVATE] = DETAIL
    elif case == "invalid-uuid":
        body["assessment_id"] = DETAIL
    elif case in ("target", "internal"):
        error = InvalidTarget if case == "target" else ValueError
        run.side_effect = error(f"{DETAIL} {KEY} {body['target']}")
    with caplog.at_level(logging.DEBUG):
        response = request(router_app(), body=body, key=WRONG if case == "header" else KEY,
                           content=f'{{"target":"{PRIVATE}"' if case == "invalid-json" else None)
    if code:
        assert_error(response, status, code)
    else:
        assert response.status_code == 200
    if case in ("target", "internal", "success"):
        run.assert_called_once()
    else:
        run.assert_not_called()
    assert_private(caplog, response)
    assert_private(caplog, response if code else None, TARGET)

def test_configured_database_persists_reputation_without_url_details(run, monkeypatch):
    from importlib import import_module
    from types import SimpleNamespace
    from tests.fakes import FakeClient

    api = import_module("app.api.reputation")
    db = FakeClient(["reputation_results"])
    monkeypatch.setattr(api, "get_settings", lambda: SimpleNamespace(supabase_configured=True, reputation_history_key=""))
    monkeypatch.setattr(api, "get_supabase", lambda: db)

    response = request(router_app(), body={"target": TARGET})
    assert response.status_code == 200
    assert response.json()["persistence_status"] == "saved"
    assert len(db.store["reputation_results"]) == 1
    row = db.store["reputation_results"][0]
    assert row["target_host"] == "example.test"
    assert "Pay/Case" not in str(row)
    assert "q=AbC" not in str(row)
    assert row["analysis_id"] == response.json()["analysis_id"]


def test_database_write_failure_preserves_reputation_result(run, monkeypatch):
    from importlib import import_module
    from types import SimpleNamespace

    api = import_module("app.api.reputation")
    monkeypatch.setattr(api, "get_settings", lambda: SimpleNamespace(supabase_configured=True))
    monkeypatch.setattr(api, "get_supabase", lambda: (_ for _ in ()).throw(RuntimeError("private failure")))

    response = request(router_app())
    assert response.status_code == 200
    assert response.json()["persistence_status"] == "failed"
    assert response.json()["module_result"]["risk_score"] == 43.25
    assert "private failure" not in response.text

