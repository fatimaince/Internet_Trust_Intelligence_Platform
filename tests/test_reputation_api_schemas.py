"""Reputation API istek ve yanıt sözleşmesi."""

from datetime import datetime, timedelta, timezone
from uuid import UUID

import pytest
from pydantic import SecretStr, ValidationError

from app.schemas.integration import ModuleResult
from tests.test_reputation_analysis_service import offline as offline


ASSESSMENT = UUID("11000000-0000-4000-8000-000000000001")
COLLECTION = UUID("22000000-0000-4000-8000-000000000002")
INSTANT = datetime(2026, 1, 2, 9, 30, tzinfo=timezone.utc)


@pytest.mark.parametrize("value", [
    "x", "example.test", "http://example.test", "https://example.test/Pay?q=Ab",
    "8.8.8.8", "2606:4700:4700::1111", "x" * 2048,
], ids=["min", "domain", "http", "https", "ipv4", "ipv6", "max"])
def test_request_preserves_secret_and_defaults(value):
    from app.schemas.reputation import ReputationAnalyzeRequest

    request = ReputationAnalyzeRequest(target=value)
    assert isinstance(request.target, SecretStr)
    assert request.target.get_secret_value() == value
    assert request.assessment_id is None


def test_request_masks_target_and_parses_uuid():
    from app.schemas.reputation import ReputationAnalyzeRequest

    target = "https://example.test/SyntheticMarker"
    request = ReputationAnalyzeRequest(target=target, assessment_id=str(ASSESSMENT))
    assert request.assessment_id == ASSESSMENT
    assert ReputationAnalyzeRequest(target=target, assessment_id=None).assessment_id is None
    for output in (str(request), repr(request), request.model_dump_json()):
        assert "SyntheticMarker" not in output


@pytest.mark.parametrize("payload", [
    {}, {"target": ""}, {"target": " \t "}, {"target": "x" * 2049},
    {"target": None}, {"target": 123},
    {"target": "example.test", "assessment_id": "invalid"},
    {"target": "example.test", "providers": []},
], ids=["missing", "empty", "blank", "too-long", "null", "number", "uuid", "extra"])
def test_invalid_request(payload):
    from app.schemas.reputation import ReputationAnalyzeRequest

    with pytest.raises(ValidationError):
        ReputationAnalyzeRequest.model_validate(payload)


def response_data(status="success", code=None):
    return {
        "analysis_id": "33000000-0000-4000-8000-000000000003",
        "assessment_id": str(ASSESSMENT),
        "collection_id": str(COLLECTION),
        "collection_status": status,
        "collected_at": "2026-01-02T12:30:00+03:00",
        "rules_version": "1.0.0",
        "score_model_version": "2.4.1",
        "sources": ["virustotal"],
        "error_code": code,
        "module_result": {
            "module": "reputation",
            "entity": "example.test",
            "risk_score": None if status == "failed" else 37.5,
            "confidence_score": 0 if status == "failed" else 56,
            "analyzed_at": "2026-01-02T04:30:00-05:00",
        },
    }


@pytest.mark.parametrize(("status", "code"), [
    ("success", None), ("partial", "collection_partial"), ("failed", "collection_failed"),
])
def test_response_contract_and_utc(status, code):
    from app.schemas.reputation import ReputationAnalyzeResponse

    data = response_data(status, code)
    if status == "success":
        del data["error_code"]
    response = ReputationAnalyzeResponse.model_validate(data)
    assert set(response.model_dump()) == {
        "analysis_id", "assessment_id", "collection_id", "collection_status", "collected_at",
        "rules_version", "score_model_version", "sources", "persistence_status", "error_code", "module_result",
    }
    assert response.assessment_id == ASSESSMENT
    assert response.collection_id == COLLECTION
    assert response.collection_status == status
    assert response.score_model_version == "2.4.1"
    assert response.error_code == code
    assert response.persistence_status == "not_attempted"
    result = response.module_result
    assert isinstance(result, ModuleResult)
    assert result.module == "reputation"
    assert result.risk_score == data["module_result"]["risk_score"]
    assert result.confidence_score == data["module_result"]["confidence_score"]
    for instant in (response.collected_at, result.analyzed_at):
        assert instant == INSTANT
        assert instant.utcoffset() == timedelta(0)
    assert ReputationAnalyzeResponse.model_validate_json(response.model_dump_json()) == response


@pytest.mark.parametrize(("status", "code"), [
    ("success", "collection_partial"), ("success", "collection_failed"),
    ("partial", None), ("partial", "collection_failed"),
    ("failed", None), ("failed", "collection_partial"),
    ("unknown", None), ("success", "unexpected"),
])
def test_inconsistent_status_and_code(status, code):
    from app.schemas.reputation import ReputationAnalyzeResponse

    with pytest.raises(ValidationError):
        ReputationAnalyzeResponse.model_validate(response_data(status, code))


@pytest.mark.parametrize("field", [
    "assessment_id", "collection_id", "collection_status", "collected_at",
    "score_model_version", "module_result",
])
def test_required_response_field_cannot_be_omitted(field):
    from app.schemas.reputation import ReputationAnalyzeResponse

    data = response_data()
    del data[field]
    with pytest.raises(ValidationError):
        ReputationAnalyzeResponse.model_validate(data)


@pytest.mark.parametrize(("field", "value"), [
    ("risk_score", 0), ("risk_score", 55), ("confidence_score", 1),
    ("confidence_score", None),
])
def test_failed_collection_requires_unknown_risk_and_zero_confidence(field, value):
    from app.schemas.reputation import ReputationAnalyzeResponse

    data = response_data("failed", "collection_failed")
    data["module_result"][field] = value
    with pytest.raises(ValidationError):
        ReputationAnalyzeResponse.model_validate(data)


@pytest.mark.parametrize(("field", "value"), [
    ("module", "reputation"), ("raw_data", {}), ("error", "internal"),
    ("persistence_status", "unknown"), ("assessment_id", "invalid"),
    ("collection_id", "invalid"), ("collected_at", "2026-01-02T09:30:00"),
    ("module_result.module", "domain"),
])
def test_response_rejects_invalid_or_private_fields(field, value):
    from app.schemas.reputation import ReputationAnalyzeResponse

    data = response_data()
    if field == "module_result.module":
        data["module_result"]["module"] = value
    else:
        data[field] = value
    with pytest.raises(ValidationError):
        ReputationAnalyzeResponse.model_validate(data)
