"""Reputation collector unit testleri - gerçek API'ye gitmez, sahte yanıt kullanır.

Çalıştırma (proje kökünden):  pytest tests/
"""
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from modules.reputation.collectors import (AbuseIPDBCollector, CollectorError,  # noqa: E402
                                           OpenPhishCollector, RawRecord,
                                           URLhausCollector)
from modules.reputation.collectors.base import detect_indicator_type  # noqa: E402
from modules.reputation import run_collectors  # noqa: E402
from modules.reputation.storage import JsonlStore  # noqa: E402


def fake_session(status=200, json_data=None, text=""):
    resp = MagicMock()
    resp.status_code = status
    resp.json.return_value = json_data or {}
    resp.text = text
    resp.raise_for_status.return_value = None
    session = MagicMock()
    session.headers = {}
    session.get.return_value = resp
    return session


# --- yardımcılar ---------------------------------------------------------

@pytest.mark.parametrize("value,expected", [
    ("http://evil.example/x.exe", "url"),
    ("185.220.101.4", "ip"),
    ("2001:db8::1", "ip"),
    ("evil.example", "domain"),
])
def test_detect_indicator_type(value, expected):
    assert detect_indicator_type(value) == expected


def test_payload_hash_is_stable():
    a = RawRecord("x", "url", {"b": 1, "a": 2})
    b = RawRecord("x", "url", {"a": 2, "b": 1})
    assert a.payload_hash == b.payload_hash


# --- OpenPhish -----------------------------------------------------------

def test_openphish_parses_and_dedupes():
    feed = "https://a.example/login\n\nhttps://b.example/x\nhttps://a.example/login\n"
    c = OpenPhishCollector(session=fake_session(text=feed))
    records = c.fetch()
    assert [r.indicator for r in records] == ["https://a.example/login", "https://b.example/x"]
    assert records[0].payload == {"host": "a.example", "category": "phishing"}


# --- URLhaus -------------------------------------------------------------

URLHAUS_OK = {
    "query_status": "ok",
    "urls": [{
        "id": "123", "url": "http://1.2.3.4/bin.sh", "host": "1.2.3.4",
        "url_status": "online", "threat": "malware_download",
        "tags": ["mirai"], "date_added": "2026-12-01 10:00:00 UTC",
        "blacklists": {"spamhaus_dbl": "not listed"},
        "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
    }],
}


def test_urlhaus_parses_records_and_sends_key():
    session = fake_session(json_data=URLHAUS_OK)
    records = URLhausCollector(auth_key="KEY", session=session).fetch()
    assert session.headers["Auth-Key"] == "KEY"
    assert len(records) == 1
    assert records[0].indicator_type == "url"
    assert records[0].payload["tags"] == ["mirai"]


def test_urlhaus_requires_key():
    with pytest.raises(CollectorError):
        URLhausCollector(auth_key="", session=fake_session())


def test_urlhaus_bad_status_raises():
    with pytest.raises(CollectorError):
        URLhausCollector(auth_key="K", session=fake_session(json_data={"query_status": "unknown_auth_key"})).fetch()


def test_unauthorized_is_not_retried():
    session = fake_session(status=401)
    with pytest.raises(CollectorError, match="yetkisiz"):
        URLhausCollector(auth_key="WRONG", session=session).fetch()
    assert session.get.call_count == 1


# --- AbuseIPDB -----------------------------------------------------------

def test_abuseipdb_blacklist():
    data = {"data": [
        {"ipAddress": "5.6.7.8", "abuseConfidenceScore": 100,
         "lastReportedAt": "2026-12-02T08:00:00+00:00", "countryCode": "NL"},
    ]}
    session = fake_session(json_data=data)
    records = AbuseIPDBCollector(api_key="K", session=session).fetch()
    assert records[0].indicator == "5.6.7.8"
    assert records[0].indicator_type == "ip"
    assert records[0].payload["abuse_confidence_score"] == 100
    assert session.get.call_args.kwargs["params"]["confidenceMinimum"] == 90


def test_abuseipdb_api_error():
    session = fake_session(json_data={"errors": [{"detail": "Daily rate limit exceeded"}]})
    with pytest.raises(CollectorError):
        AbuseIPDBCollector(api_key="K", session=session).fetch()


# --- runner + yerel depolama ---------------------------------------------

def test_run_continues_after_one_source_fails(tmp_path, monkeypatch):
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)
    good = OpenPhishCollector(session=fake_session(text="https://p.example/x\n"))
    real_build = run_collectors.build_collector
    monkeypatch.setattr(run_collectors, "build_collector",
                        lambda n: good if n == "openphish" else real_build(n))

    summary = run_collectors.run(["openphish", "urlhaus"], JsonlStore(str(tmp_path)))
    assert summary["openphish"] == 1
    assert str(summary["urlhaus"]).startswith("HATA")
    assert (tmp_path / "openphish.jsonl").read_text().count("\n") == 1


# --- komut satırı -------------------------------------------------------

def test_main_without_sources_runs_all(monkeypatch, tmp_path):
    called = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(run_collectors, "run",
                        lambda sources, store: called.setdefault("sources", sources) and {s: 0 for s in sources})
    assert run_collectors.main(["--dry-run"]) == 0
    assert called["sources"] == run_collectors.ALL_SOURCES


def test_main_with_one_source(monkeypatch, tmp_path):
    called = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(run_collectors, "run",
                        lambda sources, store: called.setdefault("sources", sources) and {s: 0 for s in sources})
    assert run_collectors.main(["urlhaus", "--dry-run"]) == 0
    assert called["sources"] == ["urlhaus"]


def test_main_rejects_unknown_source():
    with pytest.raises(SystemExit):
        run_collectors.parse_args(["virustotal", "--dry-run"])
