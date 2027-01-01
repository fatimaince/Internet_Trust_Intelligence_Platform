from app.database.health import REQUIRED_TABLES, check_database
from tests.fakes import FakeClient


def test_all_tables_present():
    r = check_database(FakeClient(list(REQUIRED_TABLES)))
    assert r["ok"] is True
    assert set(r["tables"]) == set(REQUIRED_TABLES)


def test_missing_table_reported():
    tables = [t for t in REQUIRED_TABLES if t != "evidence"]
    r = check_database(FakeClient(tables))
    assert r["ok"] is False
    assert r["tables"]["evidence"].startswith("error")
    assert r["tables"]["analyses"] == "ok"


def test_behavior_results_is_required_for_platform_readiness():
    tables = [t for t in REQUIRED_TABLES if t != "behavior_results"]
    r = check_database(FakeClient(tables))
    assert r["ok"] is False
    assert r["tables"]["behavior_results"].startswith("error")
