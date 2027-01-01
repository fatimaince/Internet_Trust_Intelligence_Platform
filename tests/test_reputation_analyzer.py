"""Reputation analiz motoru birim testleri."""

from copy import deepcopy
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from common.envelope import CollectionEnvelope

from modules.reputation.analyzers.config import (
    RULES_VERSION,
    RULE_SEVERITIES,
)
from modules.reputation.analyzers.findings import (
    ReputationAnalysis,
    ReputationFinding,
)
from modules.reputation.analyzers.engine import (
    analyze_reputation,
)


# Doğrudan OpenPhish kanıtı için kayıt tam hedef URL ile eşleşmeli.
TARGET = "https://example.com/login"


@pytest.fixture
def record():
    return CollectionEnvelope(
        assessment_id=str(uuid4()),
        module="reputation",
        target=TARGET,
        sources=[
            "virustotal",
            "openphish",
            "alienvault_otx",
        ],
        collection_status="success",
        raw_data={
            "indicators": [
                {
                    "provider": "virustotal",
                    "verdict": "malicious",
                },
                {
                    "provider": "openphish",
                    "verdict": "malicious",
                },
                {
                    "provider": "alienvault_otx",
                    "verdict": "harmless",
                },
            ],
            "blacklist_matches": ["openphish"],
            "phishing_indicators": [TARGET],
            "malware_indicators": [],
        },
    ).model_dump()


def test_analysis_returns_correct_model(record):
    result = analyze_reputation(record)

    assert isinstance(result, ReputationAnalysis)


def test_analysis_preserves_assessment_id(record):
    result = analyze_reputation(record)

    assert result.assessment_id == UUID(
        record["assessment_id"]
    )


def test_analysis_preserves_collection_id(record):
    result = analyze_reputation(record)

    assert result.collection_id == UUID(
        record["collection_id"]
    )


def test_analysis_preserves_target(record):
    result = analyze_reputation(record)

    assert result.entity == TARGET


def test_analysis_preserves_collection_status(record):
    result = analyze_reputation(record)

    assert result.collection_status == "success"


def test_analysis_uses_current_rules_version(record):
    result = analyze_reputation(record)

    assert result.rules_version == RULES_VERSION


def test_analysis_evaluates_all_rules_on_success(record):
    result = analyze_reputation(record)

    assert set(result.rules_evaluated) == set(
        RULE_SEVERITIES
    )

    assert len(result.rules_evaluated) == 11


def test_analysis_generates_findings(record):
    result = analyze_reputation(record)

    assert len(result.findings) > 0

    assert all(
        isinstance(finding, ReputationFinding)
        for finding in result.findings
    )


def test_analysis_detects_expected_risks(record):
    result = analyze_reputation(record)

    codes = {
        finding.code
        for finding in result.findings
    }

    assert codes == {
        "REP_MULTIPLE_MALICIOUS",
        "REP_BLACKLIST_MATCH",
        "REP_PHISHING_DETECTED",
        "REP_VERDICT_CONFLICT",
    }


def test_analysis_sorts_findings_by_severity(record):
    result = analyze_reputation(record)

    severities = [
        finding.severity
        for finding in result.findings
    ]

    assert severities == [
        "critical",
        "high",
        "medium",
        "info",
    ]


def test_analysis_uses_utc_timestamp(record):
    result = analyze_reputation(record)

    assert result.analyzed_at.tzinfo is not None
    assert result.analyzed_at.utcoffset() == timedelta(0)


def test_analysis_rejects_wrong_module(record):
    record["module"] = "domain"

    with pytest.raises(ValueError):
        analyze_reputation(record)


def test_analysis_rejects_invalid_record(record):
    record.pop("assessment_id")

    with pytest.raises(ValidationError):
        analyze_reputation(record)


def test_analysis_does_not_modify_record(record):
    original = deepcopy(record)

    analyze_reputation(record)

    assert record == original


def test_analysis_with_failed_collection(record):
    record["collection_status"] = "failed"
    record["sources"] = []
    record["error"] = "All providers failed."

    record["raw_data"] = {
        "indicators": [],
        "blacklist_matches": [],
        "phishing_indicators": [],
        "malware_indicators": [],
    }

    result = analyze_reputation(record)

    assert result.collection_status == "failed"
    assert len(result.findings) == 1

    assert (
        result.findings[0].code
        == "REP_INSUFFICIENT_DATA"
    )

    assert result.rules_evaluated == [
        "REP_INSUFFICIENT_DATA"
    ]


def test_analysis_with_partial_collection(record):
    record["collection_status"] = "partial"
    record["error"] = "One provider failed."

    result = analyze_reputation(record)

    codes = {
        finding.code
        for finding in result.findings
    }

    assert "REP_PARTIAL_COLLECTION" in codes
    assert "REP_MULTIPLE_MALICIOUS" in codes


def test_analysis_with_harmless_data(record):
    record["sources"] = ["virustotal"]

    record["raw_data"] = {
        "indicators": [
            {
                "provider": "virustotal",
                "verdict": "harmless",
            },
        ],
        "blacklist_matches": [],
        "phishing_indicators": [],
        "malware_indicators": [],
    }

    result = analyze_reputation(record)

    assert result.findings == []


def test_analysis_with_unknown_data(record):
    record["sources"] = ["virustotal"]

    record["raw_data"] = {
        "indicators": [
            {
                "provider": "virustotal",
                "verdict": "unknown",
            },
        ],
        "blacklist_matches": [],
        "phishing_indicators": [],
        "malware_indicators": [],
    }

    result = analyze_reputation(record)

    assert len(result.findings) == 1

    assert (
        result.findings[0].code
        == "REP_INSUFFICIENT_DATA"
    )


def test_analysis_is_deterministic(record):
    first = analyze_reputation(record)
    second = analyze_reputation(record)

    assert first.findings == second.findings
    assert first.rules_evaluated == second.rules_evaluated


def test_analysis_json_round_trip(record):
    result = analyze_reputation(record)

    serialized = result.model_dump_json()

    restored = ReputationAnalysis.model_validate_json(
        serialized
    )

    assert restored == result