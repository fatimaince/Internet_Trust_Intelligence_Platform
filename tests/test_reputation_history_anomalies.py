"""H2: kayıtlı geçmiş anomali motoruna güvenli biçimde bağlanır."""

from datetime import datetime, timedelta
from importlib import import_module
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.core.config import Settings
from app.database.repositories import ReputationRepository
from app.services import reputation_analysis as service
from modules.reputation.providers import ProviderResult
from tests.fakes import FakeClient
from tests.test_reputation_analysis_service import provider

TABLE = "reputation_results"
SECRET = "synthetic-team-history-key-for-tests"
HOST = "example.com"
URL = "https://example.com/Private-Path/login?ref=public-case"
HISTORY_CODES = {
    "REP_NO_BASELINE", "REP_NEW_MALICIOUS_VERDICT", "REP_MALICIOUS_RATIO_SPIKE",
    "REP_NEW_VERDICT_CONFLICT", "REP_NEW_BLACKLIST_MATCH",
    "REP_NEW_PHISHING_INDICATOR", "REP_NEW_MALWARE_INDICATOR",
}


@pytest.fixture
def db():
    return FakeClient([TABLE])


def source(name, verdict, **fields):
    fake = provider(name)
    fake.lookup.return_value = ProviderResult(name, verdict, **fields)
    return fake


def phish(*urls):
    if not urls:
        return source("openphish", "unknown")
    return source("openphish", "malicious", threat_type="phishing",
                  blacklist_matches=["openphish"], phishing_indicators=list(urls))


def memory(db, secret=SECRET):
    from app.services.reputation_history import ReputationHistory

    return ReputationHistory(lambda: ReputationRepository(db, history_key=secret))


def analyze(db, target, *providers, secret=SECRET, hours_ago=0):
    """Canlı akış: geçmişi oku, analiz et, kaydet."""
    history = memory(db, secret)
    result = service.run_reputation_analysis(target, providers=list(providers), history=history)
    history.save(target, result)
    if hours_ago:
        row = db.store[TABLE][-1]
        for field in ("collected_at", "analyzed_at"):
            moved = datetime.fromisoformat(row[field]) - timedelta(hours=hours_ago)
            row[field] = moved.isoformat()
    return result


def found(result):
    return {f.code: f for f in result.module_result.findings if f.code in HISTORY_CODES}


def test_H2_01_changed_provider_verdict_becomes_an_explained_anomaly(db):
    first = analyze(db, HOST, source("virustotal", "harmless"), hours_ago=2)
    assert set(found(first)) == {"REP_NO_BASELINE"}
    assert not found(first)["REP_NO_BASELINE"].is_anomaly

    second = analyze(db, HOST, source("virustotal", "malicious"))
    change = found(second)["REP_NEW_MALICIOUS_VERDICT"]
    assert change.is_anomaly
    past, = [item for item in change.evidence if item.source == "reputation_history"]
    assert past.raw["previous_collection_id"] == str(first.collection_id)
    assert "harmless" in past.description


def test_H2_02_unchanged_result_reports_no_anomaly(db):
    analyze(db, HOST, source("virustotal", "harmless"), hours_ago=2)
    assert found(analyze(db, HOST, source("virustotal", "harmless"))) == {}


def test_H2_03_history_never_changes_the_scores(db):
    analyze(db, URL, source("virustotal", "harmless"), phish(), hours_ago=2)
    current = (source("virustotal", "malicious"), phish(URL))
    with_history = analyze(db, URL, *current).module_result
    without = service.run_reputation_analysis(URL, providers=list(current)).module_result

    assert any(f.is_anomaly for f in with_history.findings)
    assert with_history.risk_score == without.risk_score
    assert with_history.confidence_score == without.confidence_score


def test_H2_04_only_new_indicators_of_the_same_url_are_reported(db):
    analyze(db, URL, phish(), source("virustotal", "harmless"), hours_ago=4)
    second = analyze(db, URL, phish(URL), source("virustotal", "harmless"), hours_ago=2)
    assert {"REP_NEW_PHISHING_INDICATOR", "REP_NEW_BLACKLIST_MATCH"} <= set(found(second))

    # The same feed record with a different host spelling is not a new one.
    third = analyze(db, URL, phish(URL.replace("example", "EXAMPLE")),
                    source("virustotal", "harmless"))
    assert found(third) == {}


def test_H2_05_stored_history_has_verdicts_and_codes_but_no_indicator(db):
    analyze(db, URL, phish(URL), source("virustotal", "harmless"))
    row, = db.store[TABLE]
    assert row["provider_verdicts"] == {"openphish": "malicious", "virustotal": "harmless"}
    assert row["scope_version"] == "verified-v2"
    codes = row["indicator_codes"]
    assert set(codes) == {"key_id", "blacklist", "phishing", "malware"}
    assert [len(code) for code in codes["phishing"]] == [64]
    assert codes["malware"] == []
    for private in ("Private-Path", "public-case", SECRET):
        assert private not in str(row)


@pytest.mark.parametrize("old, new", [("", SECRET), (SECRET, ""), ("another-team-key", SECRET)])
def test_H2_06_indicators_need_the_same_key_but_verdicts_do_not(db, old, new):
    vt = {"phishing_indicators": [HOST]}
    analyze(db, HOST, source("virustotal", "harmless"), secret=old, hours_ago=2)
    changes = found(analyze(db, HOST, source("virustotal", "malicious", **vt), secret=new))
    assert "REP_NEW_MALICIOUS_VERDICT" in changes
    assert "REP_NEW_PHISHING_INDICATOR" not in changes


def test_H2_07_url_without_a_key_makes_no_history_claim(db):
    for verdict, hours in (("harmless", 2), ("malicious", 0)):
        result = analyze(db, URL, source("virustotal", verdict), secret="", hours_ago=hours)
        assert found(result) == {}
    assert len(db.store[TABLE]) == 2


def test_H2_08_other_targets_and_old_records_are_not_baselines(db):
    clean = source("virustotal", "harmless")
    analyze(db, URL, clean, hours_ago=2)
    analyze(db, "https://example.com/", clean, hours_ago=2)
    analyze(db, HOST, clean, hours_ago=24 * 31)
    result = analyze(db, HOST, source("virustotal", "malicious"))
    assert set(found(result)) == {"REP_NO_BASELINE"}


@pytest.mark.parametrize("damage", [
    {"provider_verdicts": None},                       # 019 öncesi kayıt
    {"provider_verdicts": {"virustotal": "invented"}},
    {"provider_verdicts": ["virustotal"]},
    {"collected_at": "not-a-date"},
    {"collection_id": None},
])
def test_H2_09_unusable_row_is_skipped_without_hiding_a_good_one(db, damage):
    analyze(db, HOST, source("virustotal", "harmless"), hours_ago=5)
    analyze(db, HOST, source("virustotal", "harmless"), hours_ago=2)
    db.store[TABLE][-1].update(damage)
    good = db.store[TABLE][0]["collection_id"]

    change = found(analyze(db, HOST, source("virustotal", "malicious")))["REP_NEW_MALICIOUS_VERDICT"]
    assert any((item.raw or {}).get("previous_collection_id") == good for item in change.evidence)


def test_H2_10_unreadable_history_keeps_the_analysis(caplog):
    from app.services.reputation_history import ReputationHistory

    def broken():
        raise RuntimeError("private database detail")

    result = service.run_reputation_analysis(
        HOST, providers=[source("virustotal", "malicious")], history=ReputationHistory(broken))
    assert result.module_result.risk_score > 0
    assert found(result) == {}
    assert "private database detail" not in caplog.text


def test_H2_11_contradicting_history_keeps_the_analysis(db, monkeypatch):
    analyze(db, HOST, source("virustotal", "harmless"), hours_ago=2)
    original = service.to_reputation_module_result

    def convert(*args, history=None):
        if history:
            raise ValueError("Inconsistent historical snapshot")
        return original(*args, history=history)

    monkeypatch.setattr(service, "to_reputation_module_result", convert)
    fake = source("virustotal", "malicious")
    result = analyze(db, HOST, fake)
    assert result.module_result.risk_score > 0
    assert found(result) == {}
    fake.lookup.assert_called_once()


def test_H2_12_failed_collection_is_saved_but_never_a_baseline(db):
    failed = analyze(db, HOST, hours_ago=2)
    assert failed.collection_status == "failed"
    assert db.store[TABLE][0].get("provider_verdicts") is None
    result = analyze(db, HOST, source("virustotal", "malicious"))
    assert set(found(result)) == {"REP_NO_BASELINE"}


@pytest.mark.parametrize("caller", ["api", "orchestrator"])
def test_H2_13_live_callers_read_and_store_history(db, monkeypatch, caller):
    analyze(db, HOST, source("virustotal", "harmless"), hours_ago=2)
    monkeypatch.setattr(service, "build_providers", lambda: [source("virustotal", "malicious")])
    if caller == "api":
        owner = import_module("app.api.reputation")
        schema = import_module("app.schemas.reputation")
        settings = SimpleNamespace(supabase_configured=True, reputation_history_key=SECRET)
        monkeypatch.setattr(owner, "get_settings", lambda: settings)
        monkeypatch.setattr(owner, "run_reputation_analysis", service.run_reputation_analysis)
        monkeypatch.setattr(owner, "get_supabase", lambda: db)
        result = owner.analyze_reputation_target(schema.ReputationAnalyzeRequest(target=HOST))
    else:
        owner = import_module("app.services.orchestrator")
        monkeypatch.setattr(owner, "run_reputation_analysis", service.run_reputation_analysis)
        monkeypatch.setattr(owner, "get_supabase", lambda: db)
        settings = Settings(_env_file=None, reputation_history_key=SECRET)
        result = owner._run("reputation", HOST, HOST, uuid4(), uuid4(), settings)

    assert result.persistence_status == "saved"
    row = db.store[TABLE][-1]
    assert row["provider_verdicts"] == {"virustotal": "malicious"}
    assert "REP_NEW_MALICIOUS_VERDICT" in {item["code"] for item in row["findings"]}


def test_H2_14_migration_adds_the_history_columns():
    path = (Path(__file__).resolve().parents[1] / "database" / "migrations"
            / "019_reputation_history_identity.sql")
    sql = " ".join(path.read_text(encoding="utf-8").lower().split())
    for column in ("provider_verdicts jsonb", "indicator_codes jsonb", "scope_version text"):
        assert f"add column if not exists {column}" in sql
