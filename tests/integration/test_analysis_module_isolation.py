"""Regression tests for module isolation in the shared analyses table."""

from app.database.repositories import AnalysisRepository
from tests.fakes import FakeClient


def test_analysis_queries_are_isolated_by_module():
    client = FakeClient(["analyses"])
    repository = AnalysisRepository(client)

    domain = repository.create("example.com", module="domain")
    infrastructure = repository.create("example.com", module="infrastructure")

    assert domain["module"] == "domain"
    assert infrastructure["module"] == "infrastructure"

    assert repository.get_for_module(domain["id"], "domain")["id"] == domain["id"]
    assert repository.get_for_module(domain["id"], "infrastructure") is None
    assert repository.get_for_module(infrastructure["id"], "infrastructure")["id"] == infrastructure["id"]
    assert repository.get_for_module(infrastructure["id"], "domain") is None

    domain_recent = repository.list_recent(domain="example.com", module="domain")
    infrastructure_recent = repository.list_recent(domain="example.com", module="infrastructure")
    assert [row["id"] for row in domain_recent] == [domain["id"]]
    assert [row["id"] for row in infrastructure_recent] == [infrastructure["id"]]


def test_active_capacity_is_counted_per_module():
    client = FakeClient(["analyses"])
    repository = AnalysisRepository(client)

    domain = repository.create("example.com", module="domain")
    infrastructure = repository.create("example.com", module="infrastructure")

    assert [row["id"] for row in repository.list_active(module="domain")] == [domain["id"]]
    assert [row["id"] for row in repository.list_active(module="infrastructure")] == [infrastructure["id"]]


def test_legacy_unclassified_rows_are_not_assigned_to_a_module():
    client = FakeClient(["analyses"])
    repository = AnalysisRepository(client)

    legacy = repository.create("legacy.example")
    domain = repository.create("legacy.example", module="domain")

    assert legacy["module"] is None
    assert repository.get_for_module(legacy["id"], "domain") is None
    assert [row["id"] for row in repository.list_recent(module="domain")] == [domain["id"]]
