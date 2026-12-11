from fastapi.testclient import TestClient

from app.database.client import DatabaseNotConfiguredError
import app.main as main_module


def test_health_db_503_when_not_configured(monkeypatch):
    def boom():
        raise DatabaseNotConfiguredError("yapılandırılmadı")
    monkeypatch.setattr(main_module, "get_supabase", boom)
    r = TestClient(main_module.app).get("/health/db")
    assert r.status_code == 503
