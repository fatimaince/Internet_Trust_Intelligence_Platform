"""GERÇEK Supabase bağlantısı gerektirir. .env doldurulmamışsa atlanır.
Çalıştırma: pytest tests/live -v   (test verisi oluşturur ve siler)"""
import pytest

from app.core.config import get_settings
from app.database.client import get_supabase
from app.database.health import check_database
from app.database.repositories import AnalysisRepository

pytestmark = pytest.mark.skipif(not get_settings().supabase_configured,
                                reason="Supabase .env ile yapılandırılmadı")


def test_schema_is_applied():
    report = check_database(get_supabase())
    assert report["ok"], report


def test_analysis_roundtrip_and_cleanup():
    client = get_supabase()
    repo = AnalysisRepository(client)
    a = repo.create("live-test.example")
    try:
        assert repo.get(a["id"])["domain"] == "live-test.example"
        done = repo.mark_completed(a["id"], risk_score=1, risk_level="test", confidence_score=2)
        assert done["status"] == "completed"
    finally:
        client.table("analyses").delete().eq("id", a["id"]).execute()
