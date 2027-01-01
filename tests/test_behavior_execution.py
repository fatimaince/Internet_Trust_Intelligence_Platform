"""Exercise the application service without FastAPI, network or live storage."""

from types import SimpleNamespace
from unittest.mock import ANY, Mock
from uuid import UUID, uuid4

import pytest

from app.database.behavior_repository import BehaviorRecordConflict
from app.services import behavior_analysis, behavior_execution
from app.services.behavior_execution import execute_behavior
from common.envelope import CollectionEnvelope, empty_raw_data

TARGET = "https://example.test/start?token=private-query#private-fragment"


@pytest.fixture
def execution(monkeypatch):
    raw = empty_raw_data("behavior")
    raw.update(
        status_code=200,
        https_enabled=True,
        content_type="text/plain",
        security_headers={"hsts": "max-age=3600", "csp": None},
    )

    def collect(target, *, assessment_id):
        return CollectionEnvelope(
            module="behavior", target=target, assessment_id=assessment_id,
            sources=["http_observation"], collected_at="2025-01-01T00:00:00Z",
            collection_status="success", raw_data=raw,
        ).model_dump()

    collector = Mock(side_effect=collect)
    monkeypatch.setattr(behavior_analysis, "collect", collector)
    client = Mock()
    monkeypatch.setattr(behavior_execution, "get_supabase", Mock(return_value=client))
    source_id = uuid4()
    lookup = Mock(return_value={"id": str(source_id)})
    save = Mock(return_value=SimpleNamespace(analysis_id=uuid4(), confidence_checks=None))
    monkeypatch.setattr(behavior_execution.EvidenceSourceRepository, "get_by_code", lookup)
    monkeypatch.setattr(behavior_execution.BehaviorResultRepository, "save_result", save)
    return SimpleNamespace(
        raw=raw, collector=collector, source_id=source_id, lookup=lookup, save=save,
    )


@pytest.mark.parametrize("supplied", [None, uuid4(), str(uuid4())])
def test_execution_preserves_identity_and_runs_once(execution, supplied):
    result = execute_behavior(TARGET, assessment_id=supplied)
    assert isinstance(result.assessment_id, UUID)
    if supplied is not None:
        assert result.assessment_id == UUID(str(supplied))
    execution.collector.assert_called_once_with(TARGET, assessment_id=str(result.assessment_id))
    execution.lookup.assert_called_once_with("http_observation")
    execution.save.assert_called_once_with(ANY, source_id=execution.source_id)
    assert execution.save.call_args.args[0].collection_id == result.collection_id
    assert result.analysis_id == execution.save.return_value.analysis_id
    assert result.persistence_status == "saved"
    assert result.risk_score == 0
    assert result.target == result.analysis.target == "https://example.test/start"
    assert "private-" not in result.model_dump_json()


@pytest.mark.parametrize(("error", "expected"), [
    (ConnectionError("private-db"), "failed"),
    (BehaviorRecordConflict("private-conflict"), "conflict"),
])
def test_storage_errors_preserve_analysis_without_retry(execution, error, expected, caplog):
    execution.save.side_effect = error
    result = execute_behavior(TARGET)
    execution.collector.assert_called_once()
    execution.save.assert_called_once()
    assert result.persistence_status == expected
    assert result.analysis_id is None
    assert result.normalized_data["status_code"] == 200
    assert result.analysis.findings and result.risk_score == 0
    assert "private-" not in result.model_dump_json() + caplog.text


def test_missing_source_does_not_attempt_an_unlinked_insert(execution):
    execution.lookup.return_value = None
    result = execute_behavior(TARGET)
    execution.lookup.assert_called_once_with("http_observation")
    execution.save.assert_not_called()
    assert result.persistence_status == "failed"
    assert result.risk_score == 0 and result.analysis.findings


def test_degraded_response_is_saved_without_scoring(execution):
    execution.raw["content_type"] = "invalid"
    result = execute_behavior(TARGET)
    execution.collector.assert_called_once()
    execution.save.assert_called_once()
    assert result.persistence_status == "saved"
    assert result.normalized_data["status_code"] == 200
    assert result.collection_status == "partial"
    assert result.risk_score is None and result.risk_contributions == {}
    assert "private-" not in result.model_dump_json()


def test_analysis_failure_propagates_before_storage(execution):
    execution.collector.side_effect = ValueError("invalid observation")
    with pytest.raises(ValueError, match="invalid observation"):
        execute_behavior(TARGET)
    execution.collector.assert_called_once()
    behavior_execution.get_supabase.assert_not_called()
    execution.save.assert_not_called()
