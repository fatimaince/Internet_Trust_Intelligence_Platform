"""Reputation risk analizi ve anomali entegrasyon testleri."""

from copy import deepcopy
from uuid import uuid4

import pytest

from common.envelope import CollectionEnvelope

from modules.reputation.analyzers.engine import (
    analyze_reputation,
)

from modules.reputation.analyzers.findings import (
    ReputationAnalysis,
)

from modules.reputation.anomaly.config import (
    AnomalyConfig,
)

from modules.reputation.anomaly.snapshot import (
    snapshot_from_record,
)


@pytest.fixture
def record():
    return CollectionEnvelope(
        assessment_id=str(uuid4()),
        collection_id=str(uuid4()),
        module="reputation",
        target="example.com",
        collected_at="2026-12-27T12:00:00Z",
        collection_status="success",
        sources=["virustotal", "alienvault_otx"],
        raw_data={
            "indicators": [
                {
                    "provider": "virustotal",
                    "verdict": "malicious",
                },
                {
                    "provider": "alienvault_otx",
                    "verdict": "harmless",
                },
            ],
            "blacklist_matches": [],
            "phishing_indicators": [],
            "malware_indicators": [],
        },
    ).model_dump()


@pytest.fixture
def previous_snapshot(record):
    previous = deepcopy(record)

    previous["assessment_id"] = str(uuid4())
    previous["collection_id"] = str(uuid4())
    previous["collected_at"] = "2026-12-26T12:00:00Z"

    previous["raw_data"]["indicators"][0]["verdict"] = (
        "harmless"
    )

    return snapshot_from_record(previous)


def test_analysis_without_history_is_backward_compatible(record):
    result = analyze_reputation(record)

    assert isinstance(result, ReputationAnalysis)

    assert not any(
        finding.is_anomaly
        for finding in result.findings
    )

    assert "REP_NO_BASELINE" not in {
        finding.code for finding in result.findings
    }

    assert len(result.rules_evaluated) == 10


def test_analysis_with_empty_history(record):
    result = analyze_reputation(
        record,
        history=[],
    )

    codes = {
        finding.code for finding in result.findings
    }

    assert "REP_NO_BASELINE" in codes
    assert "REP_MALICIOUS_VERDICT" in codes


def test_analysis_combines_risk_and_anomaly_findings(
    record,
    previous_snapshot,
):
    result = analyze_reputation(
        record,
        history=[previous_snapshot],
    )

    codes = {
        finding.code for finding in result.findings
    }

    assert "REP_MALICIOUS_VERDICT" in codes
    assert "REP_VERDICT_CONFLICT" in codes
    assert "REP_NEW_MALICIOUS_VERDICT" in codes
    assert "REP_MALICIOUS_RATIO_SPIKE" in codes
    assert "REP_NEW_VERDICT_CONFLICT" in codes


def test_analysis_preserves_current_collection_id(
    record,
    previous_snapshot,
):
    result = analyze_reputation(
        record,
        history=[previous_snapshot],
    )

    assert str(result.collection_id) == record["collection_id"]


def test_analysis_preserves_current_assessment_id(
    record,
    previous_snapshot,
):
    result = analyze_reputation(
        record,
        history=[previous_snapshot],
    )

    assert str(result.assessment_id) == record["assessment_id"]


def test_analysis_preserves_baseline_reference(
    record,
    previous_snapshot,
):
    result = analyze_reputation(
        record,
        history=[previous_snapshot],
    )

    anomaly = next(
        finding
        for finding in result.findings
        if finding.code == "REP_NEW_MALICIOUS_VERDICT"
    )

    assert anomaly.basis["previous_collection_id"] == str(
        previous_snapshot.collection_id
    )


def test_analysis_supports_custom_anomaly_config(
    record,
    previous_snapshot,
):
    config = AnomalyConfig(
        malicious_ratio_spike=0.75,
    )

    result = analyze_reputation(
        record,
        history=[previous_snapshot],
        anomaly_config=config,
    )

    codes = {
        finding.code for finding in result.findings
    }

    assert "REP_MALICIOUS_RATIO_SPIKE" not in codes
    assert "REP_NEW_MALICIOUS_VERDICT" in codes


def test_failed_analysis_skips_anomalies(
    record,
    previous_snapshot,
):
    record["collection_status"] = "failed"
    record["error"] = "Provider unavailable"
    record["sources"] = []
    record["raw_data"] = {}

    result = analyze_reputation(
        record,
        history=[previous_snapshot],
    )

    codes = {
        finding.code for finding in result.findings
    }

    assert codes == {"REP_INSUFFICIENT_DATA"}

    assert not any(
        finding.is_anomaly
        for finding in result.findings
    )


def test_integrated_analysis_does_not_modify_record(
    record,
    previous_snapshot,
):
    original = deepcopy(record)

    analyze_reputation(
        record,
        history=[previous_snapshot],
    )

    assert record == original


def test_integrated_findings_are_sorted_by_severity(
    record,
    previous_snapshot,
):
    result = analyze_reputation(
        record,
        history=[previous_snapshot],
    )

    severity_order = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "info": 4,
    }

    ordering = [
        (severity_order[finding.severity], finding.code)
        for finding in result.findings
    ]

    assert ordering == sorted(ordering)


def test_integrated_analysis_has_unique_finding_codes(
    record,
    previous_snapshot,
):
    result = analyze_reputation(
        record,
        history=[previous_snapshot, previous_snapshot],
    )

    codes = [
        finding.code for finding in result.findings
    ]

    assert len(codes) == len(set(codes))


def test_analysis_records_evaluated_anomaly_rules(
    record,
    previous_snapshot,
):
    result = analyze_reputation(
        record,
        history=[previous_snapshot],
    )

    assert "REP_NEW_MALICIOUS_VERDICT" in result.rules_evaluated
    assert "REP_MALICIOUS_RATIO_SPIKE" in result.rules_evaluated

    # Bulgu üretmese bile değerlendirilen kural kaydedilmeli.
    assert "REP_NEW_BLACKLIST_MATCH" in result.rules_evaluated


def test_integrated_analysis_json_round_trip(
    record,
    previous_snapshot,
):
    result = analyze_reputation(
        record,
        history=[previous_snapshot],
    )

    serialized = result.model_dump_json()

    restored = ReputationAnalysis.model_validate_json(
        serialized
    )

    assert restored == result