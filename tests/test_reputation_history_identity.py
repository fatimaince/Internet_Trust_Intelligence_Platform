"""H1: geçmiş kayıtlar yalnızca birebir aynı hedefle karşılaştırılır."""

from datetime import datetime, timedelta, timezone
from importlib import import_module
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.core.config import Settings
from app.database.repositories import ReputationRepository
from app.schemas.integration import ModuleResult
from app.schemas.reputation import ReputationAnalyzeResponse
from tests.fakes import FakeClient

TABLE = "reputation_results"
SECRET = "synthetic-team-history-key-for-tests"
FILE_URL = "https://github.com/someone/project/raw/main/Setup.exe?ref=public-case"
OTHER_URL = "https://github.com/someone/project"
START = datetime(2027, 1, 1, tzinfo=timezone.utc)


def response(risk, minute):
    when = START + timedelta(minutes=minute)
    return ReputationAnalyzeResponse(
        analysis_id=uuid4(), assessment_id=uuid4(), collection_id=uuid4(),
        collection_status="success", collected_at=when,
        rules_version="1.1.0", score_model_version="1.1.0",
        sources=("virustotal", "urlhaus"),
        module_result=ModuleResult(
            module="reputation", entity="synthetic", risk_score=risk,
            confidence_score=80.0, findings=[], analyzed_at=when,
        ),
    )


@pytest.fixture
def db():
    return FakeClient([TABLE])


def save(db, target, risk, minute, secret=SECRET):
    item = response(risk, minute)
    ReputationRepository(db, history_key=secret).save(target, item)
    return item


def latest(db, target, secret=SECRET):
    history = ReputationRepository(db, history_key=secret).list_summaries(1, target)
    return history[0].baseline_comparison


def test_H1_01_file_url_is_not_a_baseline_for_its_host(db):
    # No team key is needed to tell a URL apart from its host.
    repo = ReputationRepository(db)
    repo.save(FILE_URL, response(85.0, 1))
    repo.save("github.com", response(0.0, 2))

    comparison = repo.list_summaries(1, "github.com")[0].baseline_comparison
    assert comparison.status == "no_baseline"
    assert comparison.risk_score_delta is None
    assert comparison.previous_analysis_id is None


def test_H1_02_different_urls_on_one_host_are_not_compared(db):
    save(db, FILE_URL, 85.0, 1)
    save(db, OTHER_URL, 0.0, 2)
    assert latest(db, OTHER_URL).status == "no_baseline"


def test_H1_03_same_url_skips_unrelated_records_in_between(db):
    first = save(db, FILE_URL, 0.0, 1)
    save(db, "github.com", 10.0, 2)
    save(db, OTHER_URL, 20.0, 3)
    save(db, FILE_URL, 85.0, 4)

    comparison = latest(db, FILE_URL)
    assert comparison.status == "comparable"
    assert comparison.previous_analysis_id == first.analysis_id
    assert comparison.risk_score_delta == 85.0


def test_H1_04_domain_baseline_is_found_behind_other_targets(db):
    first = save(db, "github.com", 5.0, 1)
    for minute in range(2, 12):
        save(db, FILE_URL, 85.0, minute)
    save(db, "github.com", 0.0, 20)

    comparison = latest(db, "github.com")
    assert comparison.status == "comparable"
    assert comparison.previous_analysis_id == first.analysis_id
    assert comparison.risk_score_delta == -5.0


@pytest.mark.parametrize("variant, same", [
    ("https://GITHUB.com:443/someone/project#readme", True),
    ("https://github.com/someone/Project", False),
    ("https://github.com/someone/project/", False),
    ("https://github.com/someone/project?tab=x", False),
    ("http://github.com/someone/project", False),
    ("https://github.com:8443/someone/project", False),
])
def test_H1_05_url_identity_is_exact(db, variant, same):
    save(db, OTHER_URL, 10.0, 1)
    save(db, variant, 30.0, 2)
    assert latest(db, OTHER_URL).status == ("comparable" if same else "no_baseline")


def test_H1_06_only_a_keyed_code_of_the_url_is_stored(db):
    save(db, FILE_URL, 85.0, 1)
    save(db, FILE_URL, 85.0, 2, secret=SECRET + "-other")
    save(db, "github.com", 0.0, 3)
    first, second, domain = db.store[TABLE]

    assert len(first["target_key"]) == 64
    assert set(first["target_key"]) <= set("0123456789abcdef")
    assert first["target_key"] != second["target_key"]
    # A domain or IP is already identified by its type and host.
    assert domain.get("target_key") is None
    for private in ("someone", "Setup.exe", "public-case", SECRET):
        assert private not in str(db.store)


def test_H1_07_missing_key_keeps_saving_but_never_guesses(db):
    save(db, FILE_URL, 85.0, 1, secret="")
    save(db, FILE_URL, 0.0, 2, secret="")
    assert len(db.store[TABLE]) == 2
    assert all(row.get("target_key") is None for row in db.store[TABLE])
    assert latest(db, FILE_URL, secret="").status == "no_baseline"

    save(db, "github.com", 10.0, 3, secret="")
    save(db, "github.com", 15.0, 4, secret="")
    comparison = latest(db, "github.com", secret="")
    assert comparison.status == "comparable"
    assert comparison.risk_score_delta == 5.0


def test_H1_08_old_url_rows_stay_listed_but_are_not_compared(db):
    save(db, FILE_URL, 85.0, 1, secret="")
    save(db, FILE_URL, 0.0, 2)
    history = ReputationRepository(db, history_key=SECRET).list_summaries(10, FILE_URL)
    assert len(history) == 2
    assert [item.baseline_comparison.status for item in history] == ["no_baseline"] * 2


def test_H1_09_team_key_is_a_separate_optional_setting(monkeypatch):
    monkeypatch.delenv("REPUTATION_HISTORY_KEY", raising=False)
    assert Settings(_env_file=None).reputation_history_key == ""
    assert Settings(_env_file=None, api_key="personal").reputation_history_key == ""
    monkeypatch.setenv("REPUTATION_HISTORY_KEY", SECRET)
    assert Settings(_env_file=None).reputation_history_key == SECRET


@pytest.mark.parametrize("caller", ["api", "orchestrator"])
def test_H1_10_live_callers_store_the_code(db, monkeypatch, caller):
    if caller == "api":
        owner = import_module("app.api.reputation")
        schema = import_module("app.schemas.reputation")
        settings = SimpleNamespace(supabase_configured=True, reputation_history_key=SECRET)
        monkeypatch.setattr(owner, "get_settings", lambda: settings)
        monkeypatch.setattr(owner, "run_reputation_analysis", lambda *a, **k: response(85.0, 1))
        monkeypatch.setattr(owner, "get_supabase", lambda: db)
        result = owner.analyze_reputation_target(
            schema.ReputationAnalyzeRequest(target=FILE_URL))
    else:
        owner = import_module("app.services.orchestrator")
        monkeypatch.setattr(
            owner, "run_reputation_analysis",
            lambda target, *, assessment_id, **_: response(85.0, 1).model_copy(
                update={"assessment_id": assessment_id}),
        )
        monkeypatch.setattr(owner, "get_supabase", lambda: db)
        settings = Settings(_env_file=None, reputation_history_key=SECRET)
        result = owner._run("reputation", "github.com", FILE_URL, uuid4(), uuid4(), settings)

    assert result.persistence_status == "saved"
    row = db.store[TABLE][0]
    assert len(row["target_key"]) == 64
    save(db, FILE_URL, 0.0, 5)
    assert latest(db, FILE_URL).status == "comparable"


def test_H1_11_migration_only_adds_a_nullable_validated_column():
    folder = Path(__file__).resolve().parents[1] / "database" / "migrations"
    files = list(folder.glob("019_*.sql"))
    assert [path.name for path in files] == ["019_reputation_history_identity.sql"]
    sql = " ".join(files[0].read_text(encoding="utf-8").lower().split())
    assert "alter table public.reputation_results" in sql
    assert "add column if not exists target_key text" in sql
    assert "^[0-9a-f]{64}$" in sql
    for forbidden in ("drop ", "delete ", "update ", "truncate", "not null", "grant "):
        assert forbidden not in sql
