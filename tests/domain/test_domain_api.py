
from datetime import datetime, timezone
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.main import app
from app.api import domain as domain_api
from app.api.deps import get_db, require_api_key


@pytest.fixture
def client():
    db = MagicMock()

    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[require_api_key] = lambda: None

    with TestClient(app) as test_client:
        yield test_client, db

    app.dependency_overrides.clear()


def test_list_domain_analyses_returns_empty_list(client, monkeypatch):
    test_client, db = client

    monkeypatch.setattr(
        domain_api.rs,
        "list_analyses",
        lambda *args, **kwargs: [],
    )

    response = test_client.get("/api/domain/analyses")

    assert response.status_code == 200
    assert response.json() == []


def test_list_domain_analyses_rejects_invalid_domain(client):
    test_client, _ = client

    response = test_client.get(
        "/api/domain/analyses",
        params={"domain": "not a valid domain"},
    )

    assert response.status_code == 422


def test_get_domain_analysis_returns_404_when_missing(client):
    test_client, db = client

    db.table.return_value.select.return_value.eq.return_value.eq.return_value.limit.return_value.execute.return_value.data = []

    response = test_client.get(
        f"/api/domain/analyses/{uuid4()}"
    )

    assert response.status_code == 404


def test_get_domain_analysis_rejects_invalid_include(client):
    test_client, _ = client

    response = test_client.get(
        f"/api/domain/analyses/{uuid4()}",
        params={"include": "unknown"},
    )

    assert response.status_code == 422


def test_get_domain_findings_rejects_invalid_analysis_id(client):
    test_client, _ = client

    response = test_client.get(
        "/api/domain/analyses/not-a-uuid/findings"
    )

    assert response.status_code == 422


def test_get_domain_evidence_rejects_invalid_analysis_id(client):
    test_client, _ = client

    response = test_client.get(
        "/api/domain/analyses/not-a-uuid/evidence"
    )

    assert response.status_code == 422


def test_get_domain_module_result_rejects_invalid_analysis_id(client):
    test_client, _ = client

    response = test_client.get(
        "/api/domain/analyses/not-a-uuid/module-result"
    )

    assert response.status_code == 422


def test_analyze_domain_rejects_invalid_domain(client):
    test_client, _ = client

    response = test_client.post(
        "/api/domain/analyze",
        json={"domain": "not a valid domain"},
    )

    assert response.status_code == 422
