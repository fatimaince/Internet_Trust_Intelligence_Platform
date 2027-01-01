import json
from copy import deepcopy
from datetime import datetime, timezone

import pytest

from common.envelope import CollectionEnvelope, empty_raw_data, new_uuid
from modules.behavior.analysis import (
    RULES,
    BehaviorFinding,
    BehaviorFeatureValidationError,
    analyze_behavior,
    analyze_behavior_collection,
    carry_behavior_analysis,
)
from modules.behavior.feature_engineering import engineer_behavior_features

OBSERVED_AT = datetime(2025, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
ANALYZED_AT = datetime(2025, 1, 2, 3, 5, 5, tzinfo=timezone.utc)


def _analyze(data, features=None):
    return analyze_behavior(
        data,
        target="https://example.test/",
        observed_at=OBSERVED_AT,
        features=features,
        clock=lambda: ANALYZED_AT,
    )


@pytest.fixture
def cleaned_data():
    data = empty_raw_data("behavior")
    data.update(
        {
            "status_code": 200,
            "response_time_seconds": 0.25,
            "https_enabled": True,
            "redirect_count": 0,
            "content_type": "text/html; charset=utf-8",
            "page_title": "Example page",
            "security_headers": {
                "hsts": "max-age=31536000",
                "csp": "default-src 'self'",
            },
        }
    )
    return data


@pytest.fixture
def behavior_envelope(cleaned_data):
    return CollectionEnvelope(
        assessment_id=new_uuid(),
        module="behavior",
        target="https://example.test/",
        sources=[],
        collected_at="2025-01-02T03:04:05Z",
        collection_status="success",
        raw_data=cleaned_data,
    )


def _findings(data):
    return {finding.code: finding for finding in _analyze(data).findings}


def test_registered_rule_codes_are_unique():
    codes = [rule.code for rule in RULES]

    assert len(codes) == len(set(codes))


def test_normal_response_has_explainable_neutral_findings(cleaned_data):
    result = _analyze(cleaned_data)
    findings = {finding.code: finding for finding in result.findings}

    assert result.rules_version == "1.2"
    assert result.target == "https://example.test/"
    assert result.observed_at == OBSERVED_AT
    assert result.analyzed_at == ANALYZED_AT
    assert result.rules_evaluated == [rule.code for rule in RULES]
    assert findings["HTTP_STATUS_OBSERVED"].basis == [
        {"feature": "status_code", "value": 200},
        {"feature": "http_status_class", "value": "2xx"},
        {"feature": "is_http_error", "value": False},
    ]
    assert findings["HTML_PAGE_TITLE_PRESENT"].basis[-1] == {
        "feature": "page_title",
        "value": "Example page",
    }
    assert findings["HTTPS_USED"].severity == "info"
    assert "HSTS_EFFECTIVE" in findings
    assert "CSP_PRESENT" in findings
    assert "NO_REDIRECTS_OBSERVED" in findings
    assert "HTTP_NO_RESPONSE" not in findings


@pytest.mark.parametrize(
    "status_code,status_class",
    [(200, "2xx"), (404, "4xx"), (500, "5xx"), (302, "3xx")],
)
def test_http_status_is_reported_without_treating_error_as_malicious(
    cleaned_data, status_code, status_class
):
    cleaned_data["status_code"] = status_code

    finding = _findings(cleaned_data)["HTTP_STATUS_OBSERVED"]

    assert {item["feature"]: item["value"] for item in finding.basis}["http_status_class"] == status_class
    if status_code in {404, 500}:
        assert "kötü niyet göstergesi değildir" in finding.rationale
        assert finding.severity == "info"


@pytest.mark.parametrize(
    "status_code,expected_class",
    [
        (100, "1xx"),
        (101, "1xx"),
        (199, "1xx"),
        (299, "2xx"),
        (300, "3xx"),
        (399, "3xx"),
        (400, "4xx"),
        (499, "4xx"),
        (500, "5xx"),
        (599, "5xx"),
    ],
)
def test_http_status_class_boundaries(cleaned_data, status_code, expected_class):
    cleaned_data["status_code"] = status_code

    finding = _findings(cleaned_data)["HTTP_STATUS_OBSERVED"]

    assert {item["feature"]: item["value"] for item in finding.basis}["http_status_class"] == expected_class


def test_missing_http_response_is_data_quality_and_does_not_emit_absent_header_findings():
    findings = _findings(empty_raw_data("behavior"))

    assert "HTTP_NO_RESPONSE" in findings
    assert findings["HTTP_NO_RESPONSE"].category == "data_quality"
    assert "HSTS_NOT_EFFECTIVE" not in findings
    assert "CSP_MISSING" not in findings
    assert "CONTENT_TYPE_MISSING" not in findings
    assert "NO_REDIRECTS_OBSERVED" not in findings


@pytest.mark.parametrize(
    "https_enabled,expected_code",
    [(True, "HTTPS_USED"), (False, "HTTPS_NOT_USED")],
)
def test_https_scheme_is_reported_as_a_characteristic(
    cleaned_data, https_enabled, expected_code
):
    cleaned_data["https_enabled"] = https_enabled

    findings = _findings(cleaned_data)

    assert expected_code in findings
    assert findings[expected_code].category == "characteristic"
    assert findings[expected_code].severity == "info"


def test_effective_hsts_is_reported(cleaned_data):
    finding = _findings(cleaned_data)["HSTS_EFFECTIVE"]

    assert finding.basis == [
        {"feature": "uses_https", "value": True},
        {"feature": "has_hsts", "value": True},
        {"feature": "hsts_header", "value": "max-age=31536000"},
    ]


@pytest.mark.parametrize(
    "https_enabled,hsts",
    [
        (True, None),
        (True, "max-age=0"),
        (False, "max-age=31536000"),
    ],
)
def test_hsts_not_effective_does_not_claim_malicious_behavior(
    cleaned_data, https_enabled, hsts
):
    cleaned_data["https_enabled"] = https_enabled
    cleaned_data["security_headers"]["hsts"] = hsts

    findings = _findings(cleaned_data)

    assert "HSTS_NOT_EFFECTIVE" in findings
    assert findings["HSTS_NOT_EFFECTIVE"].severity == "info"
    assert "kötü niyet kanıtı değildir" in findings["HSTS_NOT_EFFECTIVE"].rationale


def test_hsts_is_unassessable_when_https_state_is_missing(cleaned_data):
    cleaned_data["https_enabled"] = None
    cleaned_data["security_headers"]["hsts"] = "max-age=31536000"

    findings = _findings(cleaned_data)

    assert "HSTS_UNASSESSABLE" in findings
    assert "HSTS_EFFECTIVE" not in findings
    assert "HSTS_NOT_EFFECTIVE" not in findings


@pytest.mark.parametrize(
    "csp,expected_code",
    [("default-src 'self'", "CSP_PRESENT"), (None, "CSP_MISSING")],
)
def test_csp_presence_or_absence_is_described_neutrally(
    cleaned_data, csp, expected_code
):
    cleaned_data["security_headers"]["csp"] = csp

    findings = _findings(cleaned_data)

    assert expected_code in findings
    assert findings[expected_code].severity == "info"
    assert "kötü niyet" in findings[expected_code].rationale if csp is None else True


def test_missing_content_type_is_reported_as_missing_data(cleaned_data):
    cleaned_data["content_type"] = None
    cleaned_data["page_title"] = None

    finding = _findings(cleaned_data)["CONTENT_TYPE_MISSING"]

    assert finding.category == "data_quality"
    assert finding.basis[1]["value"] is None


def test_html_page_title_presence_and_absence_are_distinguished(cleaned_data):
    assert "HTML_PAGE_TITLE_PRESENT" in _findings(cleaned_data)

    cleaned_data["page_title"] = None
    findings = _findings(cleaned_data)
    finding = findings["HTML_PAGE_TITLE_MISSING"]

    assert finding.basis[2]["value"] is False
    assert "dinamik" in finding.rationale
    assert finding.severity == "info"
    assert "HTML_PAGE_TITLE_PRESENT" not in findings


def test_non_html_response_does_not_expect_page_title(cleaned_data):
    cleaned_data["content_type"] = "application/json"
    cleaned_data["page_title"] = None

    findings = _findings(cleaned_data)

    assert "NON_HTML_CONTENT" in findings
    assert "HTML_PAGE_TITLE_PRESENT" not in findings
    assert "HTML_PAGE_TITLE_MISSING" not in findings


def test_redirect_chain_is_reported_with_count(cleaned_data):
    cleaned_data["redirect_count"] = 2
    cleaned_data["redirect_chain"] = [
        {
            "from": "https://example.test/old",
            "status_code": 301,
            "to": "https://example.test/new",
        },
        {
            "from": "https://example.test/new",
            "status_code": 302,
            "to": "https://www.example.test/",
        },
    ]

    findings = _findings(cleaned_data)

    assert "REDIRECTS_OBSERVED" in findings
    assert findings["REDIRECTS_OBSERVED"].details == {"host_change_indexes": [1]}
    assert "NO_REDIRECTS_OBSERVED" not in findings
    assert {item["feature"]: item["value"] for item in findings["REDIRECTS_OBSERVED"].basis}["redirect_count"] == 2
    assert "HTTPS_REDIRECT_DOWNGRADE" not in findings


def test_https_to_http_redirect_is_an_explicit_low_severity_indicator(cleaned_data):
    cleaned_data["redirect_count"] = 1
    cleaned_data["redirect_chain"] = [
        {
            "from": "https://example.test/",
            "status_code": 302,
            "to": "http://example.test/landing",
        }
    ]

    finding = _findings(cleaned_data)["HTTPS_REDIRECT_DOWNGRADE"]

    assert finding.category == "indicator"
    assert finding.severity == "low"
    assert "tek başına" in finding.rationale


def test_analysis_is_deterministic_and_does_not_mutate_input(cleaned_data):
    original = deepcopy(cleaned_data)

    first = _analyze(cleaned_data).model_dump()
    second = _analyze(cleaned_data).model_dump()

    assert first == second
    assert cleaned_data == original


def test_matching_feature_values_can_be_injected(cleaned_data):
    features = engineer_behavior_features(cleaned_data)

    result = _analyze(cleaned_data, features=features)
    finding = next(item for item in result.findings if item.code == "HTTP_STATUS_OBSERVED")

    assert finding.basis[0]["value"] == 200


def test_missing_feature_key_is_rejected(cleaned_data):
    features = engineer_behavior_features(cleaned_data)
    features.pop("status_code")

    with pytest.raises(BehaviorFeatureValidationError, match="eksik"):
        _analyze(cleaned_data, features=features)


def test_extra_feature_key_is_rejected(cleaned_data):
    features = engineer_behavior_features(cleaned_data)
    features["unexpected"] = True

    with pytest.raises(BehaviorFeatureValidationError, match="fazla"):
        _analyze(cleaned_data, features=features)


def test_conflicting_feature_value_is_rejected(cleaned_data):
    features = engineer_behavior_features(cleaned_data)
    features["status_code"] = 404

    with pytest.raises(BehaviorFeatureValidationError, match="tutarsız"):
        _analyze(cleaned_data, features=features)


def test_missing_feature_value_is_distinct_from_none(cleaned_data):
    features = engineer_behavior_features(cleaned_data)
    features["uses_https"] = None

    with pytest.raises(BehaviorFeatureValidationError, match="tutarsız"):
        _analyze(cleaned_data, features=features)


def test_envelope_adapter_returns_separate_analysis_and_preserves_schema(
    behavior_envelope,
):
    result = analyze_behavior_collection(
        behavior_envelope,
        clock=lambda: ANALYZED_AT,
    )

    assert result.target == behavior_envelope.target
    assert result.observed_at == OBSERVED_AT
    assert result.analyzed_at == ANALYZED_AT
    assert behavior_envelope.normalized_data is None
    assert behavior_envelope.analysis_result is None


def test_analysis_serialization_is_json_compatible_and_utc(cleaned_data):
    result = _analyze(cleaned_data)

    serialized = json.loads(result.to_json())

    assert result.to_dict()["observed_at"] == "2025-01-02T03:04:05Z"
    assert serialized["observed_at"] == "2025-01-02T03:04:05Z"
    assert serialized["analyzed_at"] == "2025-01-02T03:05:05Z"
    assert serialized["findings"][0]["entity"] == result.target


def test_analysis_carrier_uses_ids_from_real_envelope(behavior_envelope):
    analysis = analyze_behavior_collection(
        behavior_envelope,
        clock=lambda: ANALYZED_AT,
    )
    carried = carry_behavior_analysis(analysis, envelope=behavior_envelope)
    serialized = json.loads(carried.to_json())

    assert carried.collection_id == behavior_envelope.collection_id
    assert carried.assessment_id == behavior_envelope.assessment_id
    assert serialized["collection_id"] == behavior_envelope.collection_id
    assert serialized["assessment_id"] == behavior_envelope.assessment_id
    assert serialized["analysis"]["observed_at"] == "2025-01-02T03:04:05Z"


def test_analysis_carrier_requires_behavior_collection_envelope():
    analysis = _analyze(empty_raw_data("behavior"))

    with pytest.raises(TypeError):
        carry_behavior_analysis(analysis, envelope={})

    with pytest.raises(ValueError):
        carry_behavior_analysis(
            analysis,
            envelope=CollectionEnvelope(
                assessment_id=new_uuid(),
                module="domain",
                target="example.test",
                collection_status="success",
                raw_data=empty_raw_data("domain"),
            ),
        )


def test_analysis_carrier_rejects_mismatched_target(behavior_envelope):
    analysis = analyze_behavior_collection(
        behavior_envelope,
        clock=lambda: ANALYZED_AT,
    )
    mismatched_envelope = CollectionEnvelope(
        collection_id=behavior_envelope.collection_id,
        assessment_id=behavior_envelope.assessment_id,
        module="behavior",
        target="https://different.example/",
        collected_at=behavior_envelope.collected_at,
        collection_status=behavior_envelope.collection_status,
        raw_data=behavior_envelope.raw_data,
    )

    with pytest.raises(ValueError, match="target.*eşleşmeli"):
        carry_behavior_analysis(analysis, envelope=mismatched_envelope)


def test_analysis_carrier_rejects_mismatched_observed_time(behavior_envelope):
    analysis = analyze_behavior_collection(
        behavior_envelope,
        clock=lambda: ANALYZED_AT,
    )
    mismatched_envelope = CollectionEnvelope(
        collection_id=behavior_envelope.collection_id,
        assessment_id=behavior_envelope.assessment_id,
        module="behavior",
        target=behavior_envelope.target,
        collected_at="2025-01-02T03:04:06Z",
        collection_status=behavior_envelope.collection_status,
        raw_data=behavior_envelope.raw_data,
    )

    with pytest.raises(ValueError, match="observed_at.*collected_at"):
        carry_behavior_analysis(analysis, envelope=mismatched_envelope)


@pytest.mark.parametrize("field_name", ["basis", "details"])
@pytest.mark.parametrize(
    "non_finite_value",
    [float("nan"), float("inf"), float("-inf")],
    ids=["nan", "positive-infinity", "negative-infinity"],
)
def test_finding_rejects_nested_non_finite_float_values(
    field_name,
    non_finite_value,
):
    data = {
        "code": "TEST_NON_FINITE",
        "title": "Non-finite value",
        "category": "data_quality",
        "severity": "info",
        "rationale": "Test input",
        "entity": "https://example.test/",
        "basis": [],
        "details": {},
    }
    nested_value = {"outer": [{"value": non_finite_value}]}
    if field_name == "basis":
        data["basis"] = [{"feature": "nested", "value": nested_value}]
    else:
        data["details"] = nested_value

    with pytest.raises(ValueError, match="sonlu olmayan float"):
        BehaviorFinding(**data)


def test_analysis_json_rejects_non_finite_value_added_after_validation(
    cleaned_data,
):
    result = _analyze(cleaned_data)
    result.findings[0].details["nested"] = [{"value": float("inf")}]

    with pytest.raises(ValueError):
        result.to_json()


def test_analysis_record_json_rejects_non_finite_value_added_after_validation(
    behavior_envelope,
):
    analysis = analyze_behavior_collection(
        behavior_envelope,
        clock=lambda: ANALYZED_AT,
    )
    analysis.findings[0].basis[0]["value"] = float("-inf")
    carried = carry_behavior_analysis(analysis, envelope=behavior_envelope)

    with pytest.raises(ValueError):
        carried.to_json()


def test_observed_time_is_normalized_to_utc(cleaned_data):
    observed_with_offset = datetime.fromisoformat("2025-01-02T06:04:05+03:00")

    result = analyze_behavior(
        cleaned_data,
        target="https://example.test/",
        observed_at=observed_with_offset,
        clock=lambda: ANALYZED_AT,
    )

    assert result.observed_at == OBSERVED_AT
    assert result.observed_at.utcoffset().total_seconds() == 0


def test_low_severity_finding_is_sorted_before_info(cleaned_data):
    cleaned_data["redirect_count"] = 1
    cleaned_data["redirect_chain"] = [
        {
            "from": "https://example.test/",
            "status_code": 302,
            "to": "http://example.test/landing",
        }
    ]

    result = _analyze(cleaned_data)

    assert result.findings[0].code == "HTTPS_REDIRECT_DOWNGRADE"
    assert result.findings[0].severity == "low"
    assert result.findings[0].entity == result.target
    assert result.findings[0].affected == ["redirect_chain[0]"]
    assert result.findings[0].is_anomaly is False


def test_redirect_return_is_an_anomaly(cleaned_data):
    cleaned_data["redirect_count"] = 2
    cleaned_data["redirect_chain"] = [
        {"from": "https://a.test/", "to": "https://b.test/", "status_code": 302},
        {"from": "https://b.test/", "to": "https://a.test/", "status_code": 302},
    ]
    finding = _findings(cleaned_data)["REDIRECT_REVISIT"]
    assert finding.is_anomaly and finding.category == "anomaly"
    assert finding.affected == ["redirect_chain[1]"]
