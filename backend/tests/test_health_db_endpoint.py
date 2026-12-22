from fastapi.testclient import TestClient

import app.main as main_module
from app.api.deps import get_app_settings
from app.core.config import Settings
from app.database.client import DatabaseNotConfiguredError

KEY = "test-key-1234567890abcdef"


def _client(monkeypatch, key=KEY):
    app = main_module.create_app()
    app.dependency_overrides[get_app_settings] = lambda: Settings(api_key=key, _env_file=None)
    return TestClient(app)


def test_health_db_requires_api_key(monkeypatch):
    assert _client(monkeypatch).get("/health/db").status_code == 401


def test_health_db_503_when_not_configured(monkeypatch):
    def boom():
        raise DatabaseNotConfiguredError("yapılandırılmadı")
    monkeypatch.setattr(main_module, "get_supabase", boom)
    r = _client(monkeypatch).get("/health/db", headers={"X-API-Key": KEY})
    assert r.status_code == 503 and r.json()["error"]["code"] == "database_not_configured"
