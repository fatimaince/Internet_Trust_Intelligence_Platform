"""Reputation risk kuralları için birim testleri."""

from copy import deepcopy

import pytest

from modules.reputation.cleaner import clean_reputation_raw_data
from modules.reputation.feature_engineering import (
    extract_reputation_features,
)
from modules.reputation.analyzers.findings import ReputationFinding
from modules.reputation.analyzers.rules import (
    evaluate_reputation_rules,
)


ENTITY = "example.com"


def evaluate(
    indicators=None,
    blacklist=None,
    phishing=None,
    malware=None,
    status="success",
):
    """Test verilerini hazırlayıp risk kurallarını çalıştırır."""

    raw_data = {
        "indicators": indicators or [],
        "blacklist_matches": blacklist or [],
        "phishing_indicators": phishing or [],
        "malware_indicators": malware or [],
    }

    cleaned = clean_reputation_raw_data(raw_data)
    features = extract_reputation_features(cleaned)

    return evaluate_reputation_rules(
        entity=ENTITY,
        collection_status=status,
        cleaned_data=cleaned,
        features=features,
    )


def get_codes(findings):
    return {finding.code for finding in findings}


def get_finding(findings, code):
    return next(
        finding for finding in findings
        if finding.code == code
    )


def test_single_malicious_verdict():
    findings = evaluate([
        {"provider": "virustotal", "verdict": "malicious"},
    ])

    finding = get_finding(
        findings,
        "REP_MALICIOUS_VERDICT",
    )

    assert finding.severity == "high"
    assert finding.category == "indicator"
    assert finding.providers == ["virustotal"]


def test_multiple_malicious_verdicts():
    findings = evaluate([
        {"provider": "virustotal", "verdict": "malicious"},
        {"provider": "openphish", "verdict": "malicious"},
    ])

    finding = get_finding(
        findings,
        "REP_MULTIPLE_MALICIOUS",
    )

    assert finding.severity == "critical"
    assert finding.basis["malicious_count"] == 2

    assert set(finding.providers) == {
        "virustotal",
        "openphish",
    }


def test_single_and_multiple_rules_are_exclusive():
    findings = evaluate([
        {"provider": "virustotal", "verdict": "malicious"},
        {"provider": "openphish", "verdict": "malicious"},
    ])

    codes = get_codes(findings)

    assert "REP_MULTIPLE_MALICIOUS" in codes
    assert "REP_MALICIOUS_VERDICT" not in codes


def test_duplicate_provider_is_not_counted_twice():
    findings = evaluate([
        {"provider": "virustotal", "verdict": "malicious"},
        {"provider": "virustotal", "verdict": "malicious"},
    ])

    codes = get_codes(findings)

    assert "REP_MALICIOUS_VERDICT" in codes
    assert "REP_MULTIPLE_MALICIOUS" not in codes

    finding = get_finding(
        findings,
        "REP_MALICIOUS_VERDICT",
    )

    assert finding.providers == ["virustotal"]


def test_suspicious_verdict():
    findings = evaluate([
        {"provider": "alienvault_otx", "verdict": "suspicious"},
    ])

    finding = get_finding(
        findings,
        "REP_SUSPICIOUS_VERDICT",
    )

    assert finding.severity == "medium"
    assert finding.providers == ["alienvault_otx"]


def test_blacklist_match():
    findings = evaluate(
        indicators=[
            {"provider": "openphish", "verdict": "malicious"},
        ],
        blacklist=["openphish"],
    )

    finding = get_finding(
        findings,
        "REP_BLACKLIST_MATCH",
    )

    assert finding.severity == "medium"
    assert finding.basis["blacklist_match_count"] == 1


def test_phishing_indicator():
    findings = evaluate(
        indicators=[
            {"provider": "openphish", "verdict": "malicious"},
        ],
        phishing=["fake_login"],
    )

    finding = get_finding(
        findings,
        "REP_PHISHING_DETECTED",
    )

    assert finding.severity == "high"
    assert finding.basis["phishing_indicator_count"] == 1


def test_malware_indicator():
    findings = evaluate(
        indicators=[
            {"provider": "urlhaus", "verdict": "malicious"},
        ],
        malware=["trojan"],
    )

    finding = get_finding(
        findings,
        "REP_MALWARE_DETECTED",
    )

    assert finding.severity == "high"
    assert finding.basis["malware_indicator_count"] == 1


def test_verdict_conflict():
    findings = evaluate([
        {"provider": "virustotal", "verdict": "malicious"},
        {"provider": "alienvault_otx", "verdict": "harmless"},
    ])

    finding = get_finding(
        findings,
        "REP_VERDICT_CONFLICT",
    )

    assert finding.severity == "info"
    assert finding.category == "data_quality"


def test_no_conflict_with_unknown():
    findings = evaluate([
        {"provider": "virustotal", "verdict": "malicious"},
        {"provider": "openphish", "verdict": "unknown"},
    ])

    assert "REP_VERDICT_CONFLICT" not in get_codes(findings)


def test_only_unknown_verdicts():
    findings = evaluate([
        {"provider": "virustotal", "verdict": "unknown"},
        {"provider": "openphish", "verdict": "unknown"},
    ])

    finding = get_finding(
        findings,
        "REP_INSUFFICIENT_DATA",
    )

    assert finding.severity == "info"
    assert finding.category == "data_quality"


def test_failed_collection():
    findings = evaluate(status="failed")

    assert get_codes(findings) == {
        "REP_INSUFFICIENT_DATA",
    }


def test_partial_collection():
    findings = evaluate(
        indicators=[
            {"provider": "virustotal", "verdict": "harmless"},
        ],
        status="partial",
    )

    finding = get_finding(
        findings,
        "REP_PARTIAL_COLLECTION",
    )

    assert finding.severity == "info"
    assert finding.category == "data_quality"


def test_partial_collection_preserves_risk_findings():
    findings = evaluate(
        indicators=[
            {"provider": "virustotal", "verdict": "malicious"},
        ],
        status="partial",
    )

    codes = get_codes(findings)

    assert "REP_PARTIAL_COLLECTION" in codes
    assert "REP_MALICIOUS_VERDICT" in codes


def test_all_harmless_verdicts():
    findings = evaluate([
        {"provider": "virustotal", "verdict": "harmless"},
        {"provider": "alienvault_otx", "verdict": "harmless"},
    ])

    assert findings == []


def test_findings_have_correct_model():
    findings = evaluate([
        {"provider": "virustotal", "verdict": "malicious"},
    ])

    assert findings

    assert all(
        isinstance(finding, ReputationFinding)
        for finding in findings
    )


def test_findings_have_correct_entity():
    findings = evaluate(
        indicators=[
            {"provider": "virustotal", "verdict": "malicious"},
        ],
        phishing=["fake_login"],
    )

    assert findings

    assert all(
        finding.entity == ENTITY
        for finding in findings
    )


def test_unique_finding_codes():
    findings = evaluate(
        indicators=[
            {"provider": "virustotal", "verdict": "malicious"},
            {"provider": "openphish", "verdict": "malicious"},
        ],
        blacklist=["openphish", "virustotal"],
        phishing=["login", "credential_theft"],
    )

    codes = [finding.code for finding in findings]

    assert len(codes) == len(set(codes))


def test_rules_do_not_modify_input():
    raw_data = {
        "indicators": [
            {"provider": "virustotal", "verdict": "malicious"},
        ],
        "blacklist_matches": [],
        "phishing_indicators": [],
        "malware_indicators": [],
    }

    cleaned = clean_reputation_raw_data(raw_data)
    features = extract_reputation_features(cleaned)

    original_cleaned = deepcopy(cleaned)
    original_features = deepcopy(features)

    evaluate_reputation_rules(
        entity=ENTITY,
        collection_status="success",
        cleaned_data=cleaned,
        features=features,
    )

    assert cleaned == original_cleaned
    assert features == original_features


def test_invalid_collection_status_is_rejected():
    with pytest.raises(ValueError):
        evaluate(status="invalid")


def test_three_malicious_providers():
    findings = evaluate([
        {"provider": "virustotal", "verdict": "malicious"},
        {"provider": "openphish", "verdict": "malicious"},
        {"provider": "urlhaus", "verdict": "malicious"},
    ])

    assert len(findings) == 1

    finding = get_finding(
        findings,
        "REP_MULTIPLE_MALICIOUS",
    )

    assert finding.severity == "critical"
    assert finding.basis["malicious_count"] == 3
    assert len(finding.providers) == 3


def test_provider_names_are_case_insensitive():
    findings = evaluate([
        {"provider": "VirusTotal", "verdict": "malicious"},
        {"provider": " VIRUSTOTAL ", "verdict": "malicious"},
    ])

    codes = get_codes(findings)

    assert "REP_MALICIOUS_VERDICT" in codes
    assert "REP_MULTIPLE_MALICIOUS" not in codes

    finding = get_finding(
        findings,
        "REP_MALICIOUS_VERDICT",
    )

    assert finding.providers == ["virustotal"]


def test_partial_collection_with_unknown_verdicts():
    findings = evaluate(
        indicators=[
            {"provider": "virustotal", "verdict": "unknown"},
        ],
        status="partial",
    )

    assert get_codes(findings) == {
        "REP_INSUFFICIENT_DATA",
        "REP_PARTIAL_COLLECTION",
    }

    assert all(
        finding.category == "data_quality"
        for finding in findings
    )


def test_failed_collection_does_not_generate_risk_indicators():
    findings = evaluate(
        indicators=[
            {"provider": "virustotal", "verdict": "malicious"},
        ],
        phishing=["fake_login"],
        malware=["trojan"],
        status="failed",
    )

    assert len(findings) == 1
    assert findings[0].code == "REP_INSUFFICIENT_DATA"
    assert findings[0].category == "data_quality"


def test_phishing_does_not_assign_unverified_provider():
    findings = evaluate(
        indicators=[
            {"provider": "virustotal", "verdict": "malicious"},
            {"provider": "openphish", "verdict": "unknown"},
        ],
        phishing=["fake_login"],
    )

    finding = get_finding(
        findings,
        "REP_PHISHING_DETECTED",
    )

    assert finding.providers == []


def test_inconsistent_feature_counts_are_rejected():
    raw_data = {
        "indicators": [
            {"provider": "virustotal", "verdict": "malicious"},
        ],
        "blacklist_matches": [],
        "phishing_indicators": [],
        "malware_indicators": [],
    }

    cleaned = clean_reputation_raw_data(raw_data)
    features = extract_reputation_features(cleaned)

    features["malicious_count"] = 5

    with pytest.raises(ValueError, match="inconsistent"):
        evaluate_reputation_rules(
            entity=ENTITY,
            collection_status="success",
            cleaned_data=cleaned,
            features=features,
        )