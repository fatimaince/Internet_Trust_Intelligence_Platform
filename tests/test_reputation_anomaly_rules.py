"""Reputation anomali kuralları için birim testleri."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from modules.reputation.anomaly.config import AnomalyConfig
from modules.reputation.anomaly.snapshot import ReputationSnapshot
from modules.reputation.anomaly.rules import evaluate_anomaly_rules
from modules.reputation.analyzers.findings import ReputationFinding


NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def make_snapshot(
    days_ago=0,
    providers=None,
    blacklist=None,
    phishing=None,
    malware=None,
    status="success",
):
    """Test için örnek Reputation snapshot oluşturur."""

    if providers is None:
        providers = {
            "virustotal": "harmless",
            "alienvault_otx": "harmless",
        }

    return ReputationSnapshot(
        assessment_id=uuid4(),
        collection_id=uuid4(),
        entity="example.com",
        target_type="domain",
        observed_at=NOW - timedelta(days=days_ago),
        collection_status=status,
        provider_verdicts=providers,
        blacklist_matches=frozenset(blacklist or []),
        phishing_indicators=frozenset(phishing or []),
        malware_indicators=frozenset(malware or []),
    )


def get_codes(findings):
    return {finding.code for finding in findings}


def get_finding(findings, code):
    return next(
        finding for finding in findings
        if finding.code == code
    )


def test_new_malicious_verdict():
    previous = make_snapshot(
        days_ago=2,
        providers={"virustotal": "harmless"},
    )

    current = make_snapshot(
        providers={"virustotal": "malicious"},
    )

    findings = evaluate_anomaly_rules(current, previous)

    finding = get_finding(
        findings,
        "REP_NEW_MALICIOUS_VERDICT",
    )

    assert finding.severity == "high"
    assert finding.category == "anomaly"
    assert finding.is_anomaly is True
    assert finding.providers == ["virustotal"]


def test_unchanged_malicious_verdict():
    previous = make_snapshot(
        days_ago=2,
        providers={"virustotal": "malicious"},
    )

    current = make_snapshot(
        providers={"virustotal": "malicious"},
    )

    findings = evaluate_anomaly_rules(current, previous)

    assert findings == []


def test_unknown_to_malicious_is_not_confirmed_change():
    previous = make_snapshot(
        days_ago=2,
        providers={"virustotal": "unknown"},
    )

    current = make_snapshot(
        providers={"virustotal": "malicious"},
    )

    findings = evaluate_anomaly_rules(current, previous)

    assert "REP_NEW_MALICIOUS_VERDICT" not in get_codes(findings)


def test_malicious_ratio_spike():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        providers={
            "virustotal": "malicious",
            "alienvault_otx": "malicious",
        },
    )

    findings = evaluate_anomaly_rules(current, previous)

    finding = get_finding(
        findings,
        "REP_MALICIOUS_RATIO_SPIKE",
    )

    assert finding.severity == "high"
    assert finding.basis["previous_ratio"] == 0.0
    assert finding.basis["current_ratio"] == 1.0
    assert finding.basis["ratio_change"] == 1.0


def test_ratio_spike_at_threshold():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        providers={
            "virustotal": "malicious",
            "alienvault_otx": "harmless",
        },
    )

    findings = evaluate_anomaly_rules(current, previous)

    assert "REP_MALICIOUS_RATIO_SPIKE" in get_codes(findings)


def test_ratio_spike_below_threshold():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        providers={
            "virustotal": "malicious",
            "alienvault_otx": "harmless",
        },
    )

    config = AnomalyConfig(malicious_ratio_spike=0.75)

    findings = evaluate_anomaly_rules(
        current,
        previous,
        config=config,
    )

    assert "REP_MALICIOUS_RATIO_SPIKE" not in get_codes(findings)


def test_ratio_requires_minimum_common_providers():
    previous = make_snapshot(
        days_ago=2,
        providers={"virustotal": "harmless"},
    )

    current = make_snapshot(
        providers={"virustotal": "malicious"},
    )

    findings = evaluate_anomaly_rules(current, previous)

    assert "REP_MALICIOUS_RATIO_SPIKE" not in get_codes(findings)


def test_new_blacklist_match():
    previous = make_snapshot(
        days_ago=2,
        blacklist=["openphish"],
    )

    current = make_snapshot(
        blacklist=["openphish", "urlhaus"],
    )

    findings = evaluate_anomaly_rules(current, previous)

    finding = get_finding(
        findings,
        "REP_NEW_BLACKLIST_MATCH",
    )

    assert finding.severity == "medium"
    assert finding.basis["new_matches"] == ["urlhaus"]


def test_existing_blacklist_is_not_anomaly():
    previous = make_snapshot(
        days_ago=2,
        blacklist=["openphish"],
    )

    current = make_snapshot(
        blacklist=["openphish"],
    )

    findings = evaluate_anomaly_rules(current, previous)

    assert "REP_NEW_BLACKLIST_MATCH" not in get_codes(findings)


def test_new_phishing_indicator():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        phishing=["fake_login"],
    )

    findings = evaluate_anomaly_rules(current, previous)

    finding = get_finding(
        findings,
        "REP_NEW_PHISHING_INDICATOR",
    )

    assert finding.severity == "high"
    assert finding.basis["new_indicators"] == ["fake_login"]


def test_new_malware_indicator():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        malware=["trojan"],
    )

    findings = evaluate_anomaly_rules(current, previous)

    finding = get_finding(
        findings,
        "REP_NEW_MALWARE_INDICATOR",
    )

    assert finding.severity == "high"
    assert finding.basis["new_indicators"] == ["trojan"]


def test_existing_indicators_are_not_anomalies():
    previous = make_snapshot(
        days_ago=2,
        phishing=["fake_login"],
        malware=["trojan"],
    )

    current = make_snapshot(
        phishing=["fake_login"],
        malware=["trojan"],
    )

    findings = evaluate_anomaly_rules(current, previous)

    assert findings == []


def test_new_verdict_conflict():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        providers={
            "virustotal": "malicious",
            "alienvault_otx": "harmless",
        },
    )

    findings = evaluate_anomaly_rules(current, previous)

    finding = get_finding(
        findings,
        "REP_NEW_VERDICT_CONFLICT",
    )

    assert finding.severity == "medium"
    assert finding.is_anomaly is True


def test_existing_conflict_is_not_new():
    providers = {
        "virustotal": "malicious",
        "alienvault_otx": "harmless",
    }

    previous = make_snapshot(
        days_ago=2,
        providers=providers,
    )

    current = make_snapshot(
        providers=providers,
    )

    findings = evaluate_anomaly_rules(current, previous)

    assert "REP_NEW_VERDICT_CONFLICT" not in get_codes(findings)


def test_no_changes_produce_no_anomalies():
    previous = make_snapshot(days_ago=2)
    current = make_snapshot()

    findings = evaluate_anomaly_rules(current, previous)

    assert findings == []


def test_anomalies_use_reputation_finding_model():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        phishing=["fake_login"],
        malware=["trojan"],
    )

    findings = evaluate_anomaly_rules(current, previous)

    assert findings

    assert all(
        isinstance(finding, ReputationFinding)
        for finding in findings
    )


def test_all_anomalies_have_anomaly_flag():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        phishing=["fake_login"],
        malware=["trojan"],
    )

    findings = evaluate_anomaly_rules(current, previous)

    assert findings

    assert all(
        finding.is_anomaly
        for finding in findings
    )


def test_failed_collection_produces_no_anomalies():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        status="failed",
        phishing=["fake_login"],
    )

    findings = evaluate_anomaly_rules(current, previous)

    assert findings == []


def test_partial_baseline_does_not_create_false_indicator():
    previous = make_snapshot(
        days_ago=2,
        status="partial",
    )

    current = make_snapshot(
        phishing=["fake_login"],
        malware=["trojan"],
    )

    findings = evaluate_anomaly_rules(current, previous)

    codes = get_codes(findings)

    assert "REP_NEW_PHISHING_INDICATOR" not in codes
    assert "REP_NEW_MALWARE_INDICATOR" not in codes


def test_new_provider_does_not_create_false_ratio_spike():
    previous = make_snapshot(
        days_ago=2,
        providers={
            "virustotal": "harmless",
            "alienvault_otx": "harmless",
        },
    )

    current = make_snapshot(
        providers={
            "virustotal": "harmless",
            "alienvault_otx": "harmless",
            "openphish": "malicious",
            "urlhaus": "malicious",
        },
    )

    findings = evaluate_anomaly_rules(current, previous)

    codes = get_codes(findings)

    assert "REP_MALICIOUS_RATIO_SPIKE" not in codes
    assert "REP_NEW_MALICIOUS_VERDICT" not in codes


def test_different_provider_sets_skip_indicator_comparison():
    previous = make_snapshot(days_ago=2)

    current = make_snapshot(
        providers={
            "virustotal": "harmless",
            "alienvault_otx": "harmless",
            "openphish": "malicious",
        },
        phishing=["fake_login"],
    )

    findings = evaluate_anomaly_rules(current, previous)

    assert "REP_NEW_PHISHING_INDICATOR" not in get_codes(findings)