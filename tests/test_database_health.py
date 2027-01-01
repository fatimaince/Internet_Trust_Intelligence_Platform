from app.database.health import REQUIRED_TABLES, check_database
from tests.fakes import FakeClient


def test_database_health_requires_collection_envelopes():
    client = FakeClient(REQUIRED_TABLES)

    result = check_database(client)

    assert result["ok"] is True
    assert result["tables"]["collection_envelopes"] == "ok"


def test_database_health_fails_when_collection_envelopes_is_missing():
    tables = [name for name in REQUIRED_TABLES if name != "collection_envelopes"]
    client = FakeClient(tables)

    result = check_database(client)

    assert result["ok"] is False
    assert result["tables"]["collection_envelopes"].startswith("error:")
