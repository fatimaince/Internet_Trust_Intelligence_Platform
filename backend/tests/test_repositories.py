from app.database.repositories import AnalysisRepository, EvidenceSourceRepository
from tests.fakes import FakeClient


def _client():
    return FakeClient(["analyses", "evidence_sources"])


def _raises(exc_type, fn):
    try:
        fn()
    except exc_type:
        return True
    return False


def test_create_and_get_analysis():
    repo = AnalysisRepository(_client())
    a = repo.create("example.com", requested_by="tester")
    assert a["status"] == "pending" and a["domain"] == "example.com"
    assert repo.get(a["id"])["id"] == a["id"]
    assert repo.get("yok") is None


def test_status_lifecycle_completed():
    repo = AnalysisRepository(_client())
    a = repo.create("example.com")
    assert repo.mark_running(a["id"])["status"] == "running"
    done = repo.mark_completed(a["id"], risk_score=12.5, risk_level="low", confidence_score=80.0)
    assert done["status"] == "completed"
    assert done["risk_score"] == 12.5 and done["confidence_score"] == 80.0  # ayrı alanlar
    assert done["completed_at"]


def test_mark_failed_truncates_message():
    repo = AnalysisRepository(_client())
    a = repo.create("example.com")
    failed = repo.mark_failed(a["id"], "x" * 5000)
    assert failed["status"] == "failed" and len(failed["error_message"]) == 1000


def test_update_rejects_unknown_field_and_bad_status():
    repo = AnalysisRepository(_client())
    a = repo.create("example.com")
    assert _raises(ValueError, lambda: repo.update(a["id"], domain="evil.com"))
    assert _raises(ValueError, lambda: repo.update(a["id"], status="bitti"))


def test_list_recent_filters_by_domain():
    repo = AnalysisRepository(_client())
    repo.create("a.com"); repo.create("b.com"); repo.create("a.com")
    assert len(repo.list_recent()) == 3
    assert len(repo.list_recent(domain="a.com")) == 2
    assert len(repo.list_recent(limit=1)) == 1


def test_evidence_source_register_is_idempotent():
    repo = EvidenceSourceRepository(_client())
    repo.register("dns", "DNS Resolver")
    repo.register("dns", "DNS Resolver v2", terms_url="https://example.org/terms")
    assert len(repo.list_all()) == 1
    assert repo.get_by_code("dns")["name"] == "DNS Resolver v2"
    assert repo.get_by_code("yok") is None
