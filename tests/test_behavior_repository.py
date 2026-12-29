"""Behavior repository testleri. Ortak sahte istemciye 013 kısıtlarını ve sayfalamayı ekler."""

import json
from datetime import timedelta
from unittest.mock import Mock
from uuid import uuid4

import pytest
from postgrest.exceptions import APIError

from app.database.behavior_repository import (
    BehaviorRecordConflict,
    BehaviorRepositoryError,
    BehaviorResultRepository,
)
from app.services import behavior_analysis
from app.services.behavior_persistence import build_behavior_record
from common.envelope import CollectionEnvelope, empty_raw_data
from tests.fakes import FakeClient, FakeQuery, FakeResult


class BehaviorQuery(FakeQuery):
    def __init__(self, store, table):
        super().__init__(store, table)
        self.orders = []
        self.page = slice(None)

    def order(self, col, desc=False):
        self.orders.append((col, desc))
        return self

    def range(self, start, end):
        self.page = slice(start, end + 1)
        return self

    def execute(self):
        if self.op == "insert":
            rows = self.store[self.table]
            if any(row[key] == self.payload[key] for row in rows for key in ("collection_id", "analysis_id")):
                raise APIError({"code": "23505", "message": "duplicate", "details": None, "hint": None})
            row = {**self.payload, "created_at": "2026-12-27T00:00:00+00:00"}
            for key in ("observed_at", "analyzed_at"):
                row[key] = row[key].replace("Z", "+00:00")
            rows.append(row)
            return FakeResult([row])

        assert self.op == "select"
        rows = super().execute().data
        for column, descending in reversed(self.orders):
            rows.sort(key=lambda row: row[column], reverse=descending)
        return FakeResult(rows[self.page])


class BehaviorClient(FakeClient):
    def table(self, name):
        assert name == "behavior_results"
        return BehaviorQuery(self.store, name)


@pytest.fixture
def repo():
    return BehaviorResultRepository(BehaviorClient(["behavior_results"]))


@pytest.fixture
def result(monkeypatch):
    def collect(target, *, assessment_id):
        raw = empty_raw_data("behavior")
        raw.update(status_code=200, response_time_seconds=0.25, https_enabled=True)
        return CollectionEnvelope(
            module="behavior", target=target, assessment_id=assessment_id,
            sources=[], collection_status="success", raw_data=raw,
            collected_at="2025-01-01T00:00:00Z",
        ).model_dump()

    monkeypatch.setattr(behavior_analysis, "collect", collect)
    return behavior_analysis.run_behavior_analysis("https://example.test/path?token=private")


def test_save_result_and_read_by_both_ids(repo, result):
    source_id = uuid4()
    record = repo.save_result(result, source_id=source_id)
    assert record == build_behavior_record(result, source_id=source_id)
    assert repo.get(str(record.analysis_id)) == record
    assert repo.get_by_collection_id(record.collection_id) == record
    rows = repo.client.store["behavior_results"]
    assert len(rows) == 1
    assert rows[0]["source_id"] == str(source_id)
    assert "private" not in json.dumps(rows)


def test_retry_compares_typed_content_without_db_metadata(repo, result):
    first = repo.save_result(result)
    retry = type(result).model_validate_json(result.model_dump_json())
    assert repo.save_result(retry) == first
    assert len(repo.client.store["behavior_results"]) == 1


@pytest.mark.parametrize("change", ["assessment_id", "source_id", "analysis_id", "collection_id", "observation"])
def test_conflict_never_overwrites_original(repo, result, change):
    original = repo.save_result(result)
    if change == "observation":
        result.normalized_data["response_time_seconds"] = 1.5
        changed = build_behavior_record(result)
    else:
        changed = original.model_copy(update={change: uuid4()})
    with pytest.raises(BehaviorRecordConflict):
        repo.save(changed)
    assert repo.get(original.analysis_id) == original
    assert len(repo.client.store["behavior_results"]) == 1


def test_missing_records_and_empty_history(repo):
    assert repo.get(uuid4()) is None
    assert repo.get_by_collection_id(uuid4()) is None
    assert repo.list_for_assessment(uuid4()) == []
    assert repo.list_for_host("example.test") == []


def test_history_filters_orders_and_paginates_in_database(repo, result):
    def save(days, *, host="example.test", assessment_id=result.assessment_id):
        target = "https://" + host
        analysis = result.analysis.model_copy(update={
            "target": target,
            "analyzed_at": result.analysis.observed_at + timedelta(days=days),
        })
        return repo.save_result(result.model_copy(update={
            "analysis": analysis, "target": target, "collection_id": uuid4(), "assessment_id": assessment_id,
        }))

    oldest = save(0)
    ties = sorted([save(1), save(1)], key=lambda row: row.analysis_id, reverse=True)
    other_host = save(2, host="other.test")
    other_assessment = save(3, assessment_id=uuid4())
    # Eşit zamanlı satırlar depoda sorgunun beklediği sıranın tersinde dursun.
    repo.client.store["behavior_results"].sort(key=lambda row: row["analysis_id"])

    assert repo.list_for_host("EXAMPLE.TEST.", limit=2) == [other_assessment, ties[0]]
    assert repo.list_for_host("example.test", limit=2, offset=2) == [ties[1], oldest]
    assert repo.list_for_host("example.test", offset=4) == []
    assert repo.list_for_assessment(str(result.assessment_id)) == [other_host, *ties, oldest]
    assert repo.list_for_assessment(result.assessment_id, limit=1, offset=2) == [ties[1]]


@pytest.mark.parametrize(("limit", "offset"), [(0, 0), (101, 0), (True, 0), (2, -1), (2, False), (2, 1.5)])
def test_invalid_pagination_never_queries_client(limit, offset):
    client = Mock()
    repo = BehaviorResultRepository(client)
    with pytest.raises(ValueError):
        repo.list_for_host("example.test", limit=limit, offset=offset)
    with pytest.raises(ValueError):
        repo.list_for_assessment(uuid4(), limit=limit, offset=offset)
    client.table.assert_not_called()


def test_database_errors_are_not_reported_as_missing_or_success(result):
    client = Mock()
    client.table.side_effect = RuntimeError("private database details")
    repo = BehaviorResultRepository(client)
    for operation, arg in (
        (repo.save_result, result), (repo.get, uuid4()), (repo.get_by_collection_id, uuid4()),
        (repo.list_for_host, "example.test"), (repo.list_for_assessment, uuid4()),
    ):
        with pytest.raises(BehaviorRepositoryError) as error:
            operation(arg)
        assert "private" not in str(error.value)


@pytest.mark.parametrize("data", [None, [], [{"analysis_id": "invalid"}]])
def test_invalid_insert_response_is_not_success(result, data):
    client = Mock()
    client.table.return_value.insert.return_value.execute.return_value = FakeResult(data)
    with pytest.raises(BehaviorRepositoryError):
        BehaviorResultRepository(client).save_result(result)


def test_foreign_key_error_cannot_be_mistaken_for_a_retry(result):
    client = Mock()
    table = client.table.return_value
    table.insert.return_value.execute.side_effect = APIError({
        "code": "23503", "message": "private source details", "details": None, "hint": None,
    })
    with pytest.raises(BehaviorRepositoryError) as error:
        BehaviorResultRepository(client).save_result(result, source_id=uuid4())
    assert "private" not in str(error.value)
    table.select.assert_not_called()


def test_duplicate_without_visible_row_is_not_success(result):
    client = Mock()
    table = client.table.return_value
    table.insert.return_value.execute.side_effect = APIError({
        "code": "23505", "message": "duplicate", "details": None, "hint": None,
    })
    table.select.return_value.eq.return_value.limit.return_value.execute.return_value = FakeResult([])
    with pytest.raises(BehaviorRepositoryError, match="okunamadı"):
        BehaviorResultRepository(client).save_result(result)


def test_invalid_stored_record_is_not_returned(repo, result):
    saved = repo.save_result(result)
    repo.client.store["behavior_results"][0]["target"] = "https://example.test/?token=private"
    with pytest.raises(BehaviorRepositoryError):
        repo.get(saved.analysis_id)


def test_risk_snapshot_preserved_on_read_and_replay(repo, result):
    saved = repo.save_result(result)
    row, = repo.client.store["behavior_results"]
    assert row["risk_score"] == 10
    assert row["risk_contributions"] == {"HSTS_NOT_EFFECTIVE": 10}
    assert row["score_model_version"] == "1.0"
    assert "private" not in json.dumps(row, allow_nan=False)
    assert repo.get(saved.analysis_id) == saved
    assert repo.save_result(result) == saved
    assert len(repo.client.store["behavior_results"]) == 1


@pytest.mark.parametrize("missing", [True, False])
def test_legacy_projection_and_migrated_nulls_are_not_rescored(repo, result, missing):
    original = repo.save_result(result)
    row, = repo.client.store["behavior_results"]
    for field in ("risk_score", "risk_contributions", "score_model_version"):
        if missing:
            row.pop(field)
        else:
            row[field] = None
    legacy = repo.get(original.analysis_id)
    assert legacy.risk_score is legacy.risk_contributions is legacy.score_model_version is None
    assert repo.list_for_assessment(result.assessment_id) == [legacy]
    assert repo.save(legacy) == legacy
    with pytest.raises(BehaviorRecordConflict):
        repo.save_result(result)
    assert repo.get(original.analysis_id) == legacy


def test_partial_projection_cannot_be_mistaken_for_legacy(repo, result):
    original = repo.save_result(result)
    repo.client.store["behavior_results"][0].pop("risk_score")
    with pytest.raises(BehaviorRepositoryError):
        repo.get(original.analysis_id)


def test_tampered_score_is_not_reported_as_success(repo, result):
    repo.save_result(result)
    repo.client.store["behavior_results"][0]["risk_score"] = 0
    with pytest.raises(BehaviorRepositoryError):
        repo.save_result(result)
