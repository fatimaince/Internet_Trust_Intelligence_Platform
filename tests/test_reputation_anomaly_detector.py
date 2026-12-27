"""Reputation anomali tespit motoru birim testleri."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from modules.reputation.anomaly.config import AnomalyConfig
from modules.reputation.anomaly.snapshot import ReputationSnapshot
from modules.reputation.anomaly.detector import (
    detect_reputation_anomalies,
)
from modules.reputation.analyzers.findings import ReputationFinding


NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def make_snapshot(
    days_ago=0,
    entity="example.com",
    status="success",
    providers=None,
    blacklist=None,
    phishing=None,
    malware=None,
):
    """Testler için örnek snapshot oluşturur."""

    if providers is None:
        providers = {
            "virustotal": "harmless",
            "alienvault_otx": "harmless",
        }

    return ReputationSnapshot(
        assessment_id=uuid4(),
        collection_id=uuid4(),
        entity=entity,
        target_type="domain",
        observed_at=NOW - timedelta(days=days_ago),
        collection_status=status,
        provider_verdicts=providers,
        blacklist_matches=frozenset(blacklist or []),
        phishing_indicators=frozenset(phishing or []),
        malware_indicators=frozenset(malware or []),
    )


@pytest.fixture
def current():
    return make_snapshot()


def get_codes(findings):
    return {finding.code for finding in findings}


def test_empty_history_returns_no_baseline(current):
    findings = detect_reputation_anomalies(current, [])

    assert len(findings) == 1
    assert findings[0].code == "REP_NO_BASELINE"


def test_no_baseline_is_information_only(current):
    findings = detect_reputation_anomalies(current, [])

    finding = findings[0]

    assert finding.category == "data_quality"
    assert finding.severity == "info"
    assert finding.is_anomaly is False


def test_no_baseline_preserves_entity(current):
    findings = detect_reputation_anomalies(current, [])

    assert findings[0].entity == current.entity


def test_failed_history_returns_no_baseline(current):
    previous = make_snapshot(
        days_ago=2,
        status="failed",
    )

    findings = detect_reputation_anomalies(
        current,
        [previous],
    )

    assert get_codes(findings) == {"REP_NO_BASELINE"}


def test_expired_history_returns_no_baseline(current):
    previous = make_snapshot(days_ago=60)

    findings = detect_reputation_anomalies(
        current,
        [previous],
    )

    assert get_codes(findings) == {"REP_NO_BASELINE"}


def test_different_target_returns_no_baseline(current):
    previous = make_snapshot(
        days_ago=2,
        entity="different.example",
    )

    findings = detect_reputation_anomalies(
        current,
        [previous],
    )

    assert get_codes(findings) == {"REP_NO_BASELINE"}


def test_failed_current_returns_no_anomalies():
    current = make_snapshot(status="failed")
    previous = make_snapshot(days_ago=2)

    findings = detect_reputation_anomalies(
        current,
        [previous],
    )

    assert findings == []


def test_unchanged_history_returns_empty_list(current):
    previous = make_snapshot(days_ago=2)

    findings = detect_reputation_anomalies(
        current,
        [previous],
    )

    assert findings == []


def test_detector_identifies_malicious_change():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        providers={
            "virustotal": "malicious",
            "alienvault_otx": "harmless",
        },
    )

    findings = detect_reputation_anomalies(
        current,
        [previous],
    )

    codes = get_codes(findings)

    assert "REP_NEW_MALICIOUS_VERDICT" in codes
    assert "REP_MALICIOUS_RATIO_SPIKE" in codes
    assert "REP_NEW_VERDICT_CONFLICT" in codes


def test_detector_identifies_new_indicators():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        blacklist=["urlhaus"],
        phishing=["fake_login"],
        malware=["trojan"],
    )

    findings = detect_reputation_anomalies(
        current,
        [previous],
    )

    codes = get_codes(findings)

    assert codes == {
        "REP_NEW_BLACKLIST_MATCH",
        "REP_NEW_PHISHING_INDICATOR",
        "REP_NEW_MALWARE_INDICATOR",
    }


def test_detector_uses_latest_valid_baseline():
    older = make_snapshot(days_ago=10)

    recent = make_snapshot(
        days_ago=1,
        phishing=["fake_login"],
    )

    current = make_snapshot(
        phishing=["fake_login"],
    )

    findings = detect_reputation_anomalies(
        current,
        [older, recent],
    )

    assert findings == []


def test_detector_skips_failed_recent_baseline():
    recent = make_snapshot(
        days_ago=1,
        status="failed",
    )

    older = make_snapshot(days_ago=5)

    current = make_snapshot(
        phishing=["fake_login"],
    )

    findings = detect_reputation_anomalies(
        current,
        [recent, older],
    )

    assert "REP_NEW_PHISHING_INDICATOR" in get_codes(
        findings
    )


def test_detector_respects_custom_configuration():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        providers={
            "virustotal": "malicious",
            "alienvault_otx": "harmless",
        },
    )

    config = AnomalyConfig(
        malicious_ratio_spike=0.75,
    )

    findings = detect_reputation_anomalies(
        current,
        [previous],
        config=config,
    )

    codes = get_codes(findings)

    assert "REP_MALICIOUS_RATIO_SPIKE" not in codes
    assert "REP_NEW_MALICIOUS_VERDICT" in codes


def test_detector_returns_reputation_findings():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        malware=["trojan"],
    )

    findings = detect_reputation_anomalies(
        current,
        [previous],
    )

    assert findings

    assert all(
        isinstance(finding, ReputationFinding)
        for finding in findings
    )


def test_detector_preserves_baseline_reference():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        phishing=["fake_login"],
    )

    findings = detect_reputation_anomalies(
        current,
        [previous],
    )

    finding = findings[0]

    assert finding.basis["previous_collection_id"] == str(
        previous.collection_id
    )

    assert finding.basis["current_collection_id"] == str(
        current.collection_id
    )


def test_detector_does_not_duplicate_findings():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        phishing=["fake_login"],
        malware=["trojan"],
    )

    findings = detect_reputation_anomalies(
        current,
        [previous, previous],
    )

    codes = [finding.code for finding in findings]

    assert len(codes) == 2
    assert len(codes) == len(set(codes))


def test_detector_is_deterministic():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        phishing=["fake_login"],
    )

    first = detect_reputation_anomalies(
        current,
        [previous],
    )

    second = detect_reputation_anomalies(
        current,
        [previous],
    )

    assert first == second


def test_detector_does_not_modify_history(current):
    history = [
        make_snapshot(days_ago=10),
        make_snapshot(days_ago=2),
    ]

    original = list(history)

    detect_reputation_anomalies(current, history)

    assert history == original


def test_detector_excludes_current_record(current):
    findings = detect_reputation_anomalies(
        current,
        [current],
    )

    assert get_codes(findings) == {"REP_NO_BASELINE"}


def test_detector_rejects_future_baseline(current):
    future = make_snapshot(days_ago=-2)

    findings = detect_reputation_anomalies(
        current,
        [future],
    )

    assert get_codes(findings) == {"REP_NO_BASELINE"}