"""Reputation analiz yapılandırması için birim testleri."""

from typing import get_args

import pytest

from app.schemas.integration import Severity
from modules.reputation.analyzers.config import (
    RULES_VERSION,
    RULE_SEVERITIES,
    MULTIPLE_MALICIOUS_THRESHOLD,
)


def test_rules_version():
    assert RULES_VERSION == "1.3.0"


def test_rule_count():
    assert len(RULE_SEVERITIES) == 13


def test_all_rules_have_reputation_prefix():
    for code in RULE_SEVERITIES:
        assert code.startswith("REP_")


def test_all_severities_follow_common_contract():
    allowed_severities = get_args(Severity)

    for severity in RULE_SEVERITIES.values():
        assert severity in allowed_severities


def test_multiple_malicious_threshold():
    assert MULTIPLE_MALICIOUS_THRESHOLD == 2


def test_threshold_is_positive_integer():
    assert type(MULTIPLE_MALICIOUS_THRESHOLD) is int
    assert MULTIPLE_MALICIOUS_THRESHOLD >= 2


@pytest.mark.parametrize(
    "code, expected_severity",
    [
        ("REP_MALICIOUS_VERDICT", "high"),
        ("REP_MULTIPLE_MALICIOUS", "critical"),
        ("REP_SUSPICIOUS_VERDICT", "medium"),
        ("REP_BLACKLIST_MATCH", "medium"),
        ("REP_PHISHING_DETECTED", "high"),
        ("REP_MALWARE_DETECTED", "high"),
        ("REP_VERDICT_CONFLICT", "info"),
        ("REP_INSUFFICIENT_DATA", "info"),
        ("REP_CONTEXT_ONLY", "info"),
        ("REP_PARTIAL_COLLECTION", "info"),
        ("REP_SITE_VERDICT", "info"),
        ("REP_OUTDATED_SCAN", "info"),
    ],
)
def test_rule_severity(code, expected_severity):
    assert RULE_SEVERITIES[code] == expected_severity


def test_rule_configuration_is_immutable():
    with pytest.raises(TypeError):
        RULE_SEVERITIES["REP_MALICIOUS_VERDICT"] = "low"


def test_unknown_rule_is_rejected():
    with pytest.raises(KeyError):
        _ = RULE_SEVERITIES["REP_UNKNOWN_RULE"]