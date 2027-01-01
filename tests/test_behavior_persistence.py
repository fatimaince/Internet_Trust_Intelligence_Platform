"""Behavior kayıt sözleşmesi testleri. Ağ ve veritabanı kullanılmaz."""

import json
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from app.schemas.behavior import BehaviorAnalyzeResponse
from app.schemas.behavior_record import BehaviorResultRecord
from app.services import behavior_analysis
from app.services.behavior_persistence import build_behavior_record
from common.envelope import CollectionEnvelope, empty_raw_data


@pytest.fixture
def analyze(monkeypatch):
    def run(status="success", target="https://EXAMPLE.test/private-path?token=private-query#private-fragment",
            assessment_id=None):
        raw = empty_raw_data("behavior")
        if status != "failed":
            raw.update(
                status_code=200,
                response_time_seconds=0.25,
                https_enabled=status == "success",
                content_type="text/html; charset=utf-8",
                page_title="private-title",
                security_headers={
                    "hsts": "max-age=3600; private-header",
                    "csp": "report-uri https://private-report.test/report",
                },
            )
        if status == "partial":
            raw.update(
                redirect_count=1,
                redirect_chain=[{
                    "from": "https://private-origin.test/a",
                    "to": "http://private-destination.test/b?key=private-value",
                    "status_code": 302,
                }],
            )

        def collect(target, *, assessment_id):
            return CollectionEnvelope(
                module="behavior",
                assessment_id=assessment_id,
                target=target,
                collected_at="2025-01-01T00:00:00Z",
                collection_status=status,
                error=None if status == "success" else "private-error: /private/file 10.0.0.42",
                raw_data=raw,
            ).model_dump()

        monkeypatch.setattr(behavior_analysis, "collect", collect)
        return behavior_analysis.run_behavior_analysis(target, assessment_id=assessment_id)

    return run


@pytest.mark.parametrize("status", ["success", "partial", "failed"])
def test_record_json_round_trip_and_privacy(analyze, status):
    result = analyze(status)
    before = result.model_dump(mode="json")
    record = build_behavior_record(result)
    row = record.to_row()
    payload = json.dumps(row, allow_nan=False)

    assert result.model_dump(mode="json") == before
    assert BehaviorResultRecord.model_validate(json.loads(payload)) == record
    assert BehaviorResultRecord.model_validate_json(payload) == record
    assert row["collection_status"] == status
    assert row["target"] == "https://example.test"
    assert row["host"] == "example.test"
    assert row["target_type"] == "url"
    assert row["source_id"] is None
    assert row["observed_at"] == "2025-01-01T00:00:00Z"
    assert row["rules_version"] == result.analysis.rules_version
    assert row["rules_evaluated"] == result.analysis.rules_evaluated
    assert [f["code"] for f in row["findings_snapshot"]] == [f.code for f in result.analysis.findings]
    assert not set(row["observation"]).intersection(row["derived_features"])
    assert row["risk_score"] == (0 if status == "success" else None)
    assert row["risk_contributions"] == {}
    assert row["score_model_version"] == "1.0"
    assert row["confidence_score"] == {"success": 100, "partial": 88, "failed": None}[status]
    assert not {"created_at", "raw_data", "analysis"} & row.keys()
    assert "private" not in payload and "10.0.0.42" not in payload


def test_success_keeps_observations_without_duplicate_features(analyze):
    source_id = uuid4()
    row = build_behavior_record(analyze(), source_id=source_id).to_row()
    assert row["source_id"] == str(source_id)
    assert row["collection_error"] is None
    assert row["observation"] == {
        "status_code": 200, "response_time_seconds": 0.25, "https_enabled": True, "redirect_count": 0,
    }
    assert row["derived_features"]["has_hsts"] is True
    assert row["derived_features"]["has_csp"] is True
    assert row["derived_features"]["has_page_title"] is True
    assert "uses_https" not in row["derived_features"]


def test_partial_preserves_downgrade_indicator_without_redirect_details(analyze):
    row = build_behavior_record(analyze("partial")).to_row()
    assert row["collection_error"] == "collection_partial"
    assert row["observation"]["redirect_count"] == 1
    assert row["derived_features"]["has_https_downgrade"] is True
    assert any(f["code"] == "HTTPS_REDIRECT_DOWNGRADE" for f in row["findings_snapshot"])
    assert "redirect_chain" not in json.dumps(row)
    assert "https_downgrade_hops" not in json.dumps(row)


def test_failed_preserves_unknown_values_and_data_quality(analyze):
    row = build_behavior_record(analyze("failed")).to_row()
    assert row["collection_error"] == "collection_failed"
    assert row["observation"]["status_code"] is None
    assert row["derived_features"]["has_csp"] is None
    assert row["findings_snapshot"] == [{
        "code": "HTTP_NO_RESPONSE", "category": "data_quality", "severity": "info", "is_anomaly": False,
    }]


@pytest.mark.parametrize(("target", "display", "kind", "host"), [
    ("EXAMPLE.test.", "example.test", "domain", "example.test"),
    ("bücher.test", "xn--bcher-kva.test", "domain", "xn--bcher-kva.test"),
    ("8.8.8.8", "8.8.8.8", "ip", "8.8.8.8"),
    ("https://[2606:4700:4700::1111]:443/private", "https://[2606:4700:4700::1111]", "url", "2606:4700:4700::1111"),
    ("example.test/private", "https://example.test", "url", "example.test"),
    ("http://private-user:private-password@example.test:80/a", "http://example.test", "url", "example.test"),
])
def test_target_projection_without_network(analyze, monkeypatch, target, display, kind, host):
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **kw: pytest.fail("DNS çağrısı"))
    record = build_behavior_record(analyze(target=target))
    assert (record.target, record.target_type, record.host) == (display, kind, host)
    assert "private" not in record.model_dump_json()


@pytest.mark.parametrize("target", ["https://127.0.0.1/private", "https://[invalid", "not a domain"])
def test_invalid_target_is_redacted_only_for_failed_collection(analyze, target):
    record = build_behavior_record(analyze("failed", target))
    assert record.host == record.target == "[redacted]"
    assert target not in record.model_dump_json()
    with pytest.raises(ValueError):
        build_behavior_record(analyze(target=target))


def test_same_collection_has_stable_ids_even_after_serialization(analyze):
    result = analyze(assessment_id=uuid4())
    first = build_behavior_record(result)
    replay = BehaviorAnalyzeResponse.model_validate_json(result.model_dump_json())
    assert build_behavior_record(replay).to_row() == first.to_row()
    assert first.assessment_id == result.assessment_id
    assert first.collection_id == result.collection_id
    assert len({first.analysis_id, first.assessment_id, first.collection_id}) == 3
    assert UUID(first.to_row()["analysis_id"]) == first.analysis_id

    second = build_behavior_record(analyze(assessment_id=first.assessment_id))
    assert second.assessment_id == first.assessment_id
    assert second.collection_id != first.collection_id
    assert second.analysis_id != first.analysis_id


def test_free_text_and_unknown_fields_never_reach_row(analyze):
    result = analyze()
    expected = build_behavior_record(result).to_row()
    item = result.analysis.findings[0]
    item.title = item.rationale = item.entity = "private-text"
    item.affected.append("private-target")
    item.details["extra"] = {"nested": ["private-data"]}
    item.basis.append({"feature": "private-header", "value": "private-value"})
    result.features["extra"] = "private-extra"
    result.normalized_data["extra"] = "private-extra"
    assert build_behavior_record(result).to_row() == expected


@pytest.mark.parametrize(("section", "field", "bad_value"), [
    ("observation", "response_time_seconds", float("nan")),
    ("observation", "response_time_seconds", float("inf")),
    ("observation", "status_code", True),
    ("observation", "redirect_chain", ["private-address"]),
    ("derived_features", "security_header_count", float("-inf")),
    ("derived_features", "has_hsts", "false"),
    ("derived_features", "extra", object()),
    ("findings_snapshot", "code", "private-code"),
    ("findings_snapshot", "severity", {"invalid"}),
    ("findings_snapshot", "details", {"nested": float("nan")}),
])
def test_record_rejects_invalid_json_fields(analyze, section, field, bad_value):
    row = build_behavior_record(analyze()).to_row()
    data = row[section][0] if section == "findings_snapshot" else row[section]
    data[field] = bad_value
    with pytest.raises(ValidationError):
        BehaviorResultRecord.model_validate(row)


@pytest.mark.parametrize("invalid", [float("nan"), float("inf"), float("-inf"), object()])
def test_builder_rejects_invalid_response_time(analyze, invalid):
    result = analyze()
    result.normalized_data["response_time_seconds"] = invalid
    with pytest.raises(ValidationError, match="response_time_seconds"):
        build_behavior_record(result)


@pytest.mark.parametrize("invalid", [{"unexpected"}, "false"])
def test_builder_rejects_invalid_derived_feature_type(analyze, invalid):
    result = analyze()
    result.features["has_csp"] = invalid
    with pytest.raises(ValidationError, match="has_csp"):
        build_behavior_record(result)


def test_rejects_unrelated_analysis_and_invalid_time(analyze):
    result = analyze()
    result.analysis.target = "https://different.test"
    with pytest.raises(ValueError):
        build_behavior_record(result)
    result.analysis.target = result.target
    result.analysis.observed_at += timedelta(seconds=1)
    with pytest.raises(ValueError):
        build_behavior_record(result)


def test_direct_row_validation_rejects_unredacted_values(analyze):
    row = build_behavior_record(analyze()).to_row()
    for field, value in [
        ("target", "https://example.test/?private-query"),
        ("host", "example.test/private-path"),
        ("collection_error", "private-error"),
        ("rules_version", "private-text"),
        ("rules_evaluated", ["private-text"]),
        ("analysis_id", row["collection_id"]),
        ("observed_at", "2025-01-01T00:00:00"),
    ]:
        with pytest.raises(ValidationError):
            BehaviorResultRecord.model_validate({**row, field: value})


@pytest.mark.parametrize("score", [0, 100])
def test_integer_score_contract_includes_endpoints(analyze, score):
    response = analyze().model_dump()
    assert BehaviorAnalyzeResponse.model_validate({**response, "risk_score": score}).risk_score == score


@pytest.mark.parametrize("invalid", [-1, 101, True, False, "10", 1.5, 0.0, float("nan")])
def test_score_is_strict_integer_in_api_and_storage(analyze, invalid):
    response = analyze()
    row = build_behavior_record(response).to_row()
    with pytest.raises(ValidationError):
        BehaviorAnalyzeResponse.model_validate({**response.model_dump(), "risk_score": invalid})
    with pytest.raises(ValidationError):
        BehaviorResultRecord.model_validate({**row, "risk_score": invalid})


@pytest.mark.parametrize("bad", [
    [], None, "{}", {"private-query": 5}, {"CSP_MISSING": {"url": "private"}},
    {"CSP_MISSING": True}, {"CSP_MISSING": 5.0}, {"CSP_MISSING": "5"},
    {"CSP_MISSING": -1}, {"CSP_MISSING": 0}, {"CSP_MISSING": 101},
    {"CSP_MISSING": 5}, {"HTTPS_USED": 1},
])
def test_invalid_or_unrelated_contributions(analyze, bad):
    row = build_behavior_record(analyze()).to_row()
    with pytest.raises(ValidationError):
        BehaviorResultRecord.model_validate({**row, "risk_contributions": bad})


def test_score_snapshot_rejects_inconsistent_version_and_total(analyze):
    result = analyze()
    for changes in (
        {"score_model_version": None}, {"score_model_version": "private"},
        {"risk_score": 100}, {"risk_score": None}, {"risk_score": 5, "risk_contributions": {"CSP_MISSING": 5}},
    ):
        with pytest.raises(ValueError):
            build_behavior_record(result.model_copy(update=changes))
    with pytest.raises(ValueError):
        build_behavior_record(analyze("partial").model_copy(update={"risk_score": 0}))


def test_v1_maximum_is_not_rescaled():
    from modules.behavior.scoring import score_v1

    codes = {"HTTP_STATUS_OBSERVED", "HTTPS_USED", "HTTPS_REDIRECT_DOWNGRADE",
             "HSTS_NOT_EFFECTIVE", "CSP_MISSING"}
    assert score_v1("success", codes, True) == (65, {
        "HTTPS_REDIRECT_DOWNGRADE": 50, "HSTS_NOT_EFFECTIVE": 10, "CSP_MISSING": 5,
    })
