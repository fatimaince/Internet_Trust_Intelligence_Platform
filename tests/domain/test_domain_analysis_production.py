
"""Domain analiz algoritması için üretim kalitesi testleri."""

import math

import pytest

from modules.domain.analyzers.config import (
    FEATURE_VERSION,
    MAX_RISK_SCORE,
    RULE_SCORES,
)
from modules.domain.analyzers.engine import (
    _extract_features,
    _normalize_data_quality_issues,
    analyze_domain_features,
)
from modules.domain.analyzers.findings import Finding
from modules.domain.analyzers.rules import evaluate_domain_rules


# ---------------------------------------------------------
# FINDING VALIDATION
# ---------------------------------------------------------

class TestFindingProduction:

    def test_empty_description_is_allowed(self):
        finding = Finding(
            code="TEST",
            title="Test",
            description="",
            severity="low",
        )

        assert finding.description == ""

    def test_empty_code_is_rejected(self):
        with pytest.raises(ValueError):
            Finding(
                code="",
                title="Test",
                description="Description",
                severity="low",
            )

    def test_empty_title_is_rejected(self):
        with pytest.raises(ValueError):
            Finding(
                code="TEST",
                title="",
                description="Description",
                severity="low",
            )

    def test_invalid_description_type_is_rejected(self):
        with pytest.raises(TypeError):
            Finding(
                code="TEST",
                title="Test",
                description=None,
                severity="low",
            )

    @pytest.mark.parametrize(
        "score",
        [-1, -100, 1.5, True, False, "25", None],
    )
    def test_invalid_scores_are_rejected(self, score):
        with pytest.raises((ValueError, TypeError)):
            Finding(
                code="TEST",
                title="Test",
                description="Description",
                severity="low",
                score=score,
            )

    def test_large_positive_integer_score_is_allowed(self):
        finding = Finding(
            code="TEST",
            title="Test",
            description="Description",
            severity="critical",
            score=10**100,
        )

        assert finding.score == 10**100

    def test_evidence_must_be_dictionary(self):
        with pytest.raises(TypeError):
            Finding(
                code="TEST",
                title="Test",
                description="Description",
                severity="low",
                evidence=[],
            )

    def test_recommendation_must_be_string_or_none(self):
        with pytest.raises(TypeError):
            Finding(
                code="TEST",
                title="Test",
                description="Description",
                severity="low",
                recommendation=123,
            )

    def test_to_dict_preserves_all_fields(self):
        finding = Finding(
            code="TEST",
            title="Test",
            description="Description",
            severity="high",
            score=25,
            evidence={"domain_age_days": 10},
            recommendation="Review domain.",
        )

        result = finding.to_dict()

        assert result == {
            "code": "TEST",
            "title": "Test",
            "description": "Description",
            "severity": "high",
            "score": 25,
            "evidence": {"domain_age_days": 10},
            "recommendation": "Review domain.",
        }


# ---------------------------------------------------------
# RULE ENGINE VALIDATION
# ---------------------------------------------------------

class TestRulesProduction:

    def test_non_mapping_input_is_rejected(self):
        with pytest.raises(TypeError):
            evaluate_domain_rules(None)

    def test_empty_features_return_no_findings(self):
        assert evaluate_domain_rules({}) == []

    def test_all_generated_scores_match_configuration(self):
        findings = evaluate_domain_rules({
            "domain_age_days": 10,
            "days_until_expiration": 5,
            "nameserver_count": 0,
            "ssl_expired": True,
            "dnssec_enabled": False,
        })

        for finding in findings:
            assert finding.score == RULE_SCORES[finding.code]

    @pytest.mark.parametrize(
        ("age", "expected"),
        [
            (0, "DOMAIN_RECENTLY_REGISTERED"),
            (30, "DOMAIN_RECENTLY_REGISTERED"),
            (31, "DOMAIN_YOUNG"),
            (180, "DOMAIN_YOUNG"),
            (181, None),
        ],
    )
    def test_domain_age_boundaries(self, age, expected):
        findings = evaluate_domain_rules({
            "domain_age_days": age,
        })

        codes = {finding.code for finding in findings}

        if expected:
            assert expected in codes
        else:
            assert not codes

    @pytest.mark.parametrize(
        ("days", "expected"),
        [
            (-1, "DOMAIN_EXPIRED"),
            (0, "DOMAIN_EXPIRING_SOON"),
            (7, "DOMAIN_EXPIRING_SOON"),
            (8, "DOMAIN_EXPIRING_WARNING"),
            (30, "DOMAIN_EXPIRING_WARNING"),
            (31, None),
        ],
    )
    def test_expiration_boundaries(self, days, expected):
        findings = evaluate_domain_rules({
            "days_until_expiration": days,
        })

        codes = {finding.code for finding in findings}

        if expected:
            assert expected in codes
        else:
            assert not codes

    @pytest.mark.parametrize(
        "value",
        [
            None,
            "unknown",
            True,
            False,
            float("nan"),
            float("inf"),
            float("-inf"),
        ],
    )
    def test_invalid_age_values_are_ignored(self, value):
        findings = evaluate_domain_rules({
            "domain_age_days": value,
        })

        assert findings == []

    def test_expired_ssl_takes_precedence(self):
        findings = evaluate_domain_rules({
            "ssl_expired": True,
            "ssl_valid": False,
        })

        codes = {finding.code for finding in findings}

        assert "SSL_CERTIFICATE_EXPIRED" in codes
        assert "SSL_CERTIFICATE_INVALID" not in codes

    def test_ssl_expiration_boundary(self):
        findings = evaluate_domain_rules({
            "ssl_expired": False,
            "ssl_valid": True,
            "certificate_days_remaining": 30,
        })

        codes = {finding.code for finding in findings}

        assert "SSL_CERTIFICATE_EXPIRING_SOON" in codes

    def test_ssl_expiration_outside_warning_period(self):
        findings = evaluate_domain_rules({
            "ssl_expired": False,
            "ssl_valid": True,
            "certificate_days_remaining": 31,
        })

        codes = {finding.code for finding in findings}

        assert "SSL_CERTIFICATE_EXPIRING_SOON" not in codes


# ---------------------------------------------------------
# ENGINE INPUT VALIDATION
# ---------------------------------------------------------

class TestEngineProduction:

    def test_non_mapping_input_is_rejected(self):
        invalid_inputs = [
            None,
            [],
            "example.com",
            123,
            True,
        ]

        for value in invalid_inputs:
            with pytest.raises(TypeError):
                analyze_domain_features(value)

    def test_nested_features_are_extracted(self):
        result = _extract_features({
            "features": {
                "domain_age_days": 10,
            },
            "feature_version": FEATURE_VERSION,
            "evidence": {"source": "rdap"},
        })

        assert result == {
            "domain_age_days": 10,
        }

    def test_flat_features_are_extracted(self):
        result = _extract_features({
            "domain_age_days": 10,
            "feature_version": FEATURE_VERSION,
            "evidence": {},
        })

        assert result == {
            "domain_age_days": 10,
        }

    def test_invalid_nested_features_fall_back_to_flat_features(self):
        result = _extract_features({
            "features": [],
            "domain_age_days": 10,
            "feature_version": FEATURE_VERSION,
        })

        assert result == {
            "features": [],
            "domain_age_days": 10,
        }

    def test_unknown_feature_version_is_accepted(self):
        result = analyze_domain_features({
            "features": {},
            "feature_version": "unknown",
        })

        assert result["validation_warnings"] == []

    def test_current_feature_version_is_accepted(self):
        result = analyze_domain_features({
            "features": {},
            "feature_version": FEATURE_VERSION,
        })

        assert result["validation_warnings"] == []

    def test_unsupported_feature_version_generates_warning(self):
        result = analyze_domain_features({
            "features": {},
            "feature_version": "999",
        })

        assert (
            "UNSUPPORTED_FEATURE_VERSION:999"
            in result["validation_warnings"]
        )

    def test_missing_feature_version_uses_unknown(self):
        result = analyze_domain_features({
            "features": {},
        })

        assert result["feature_version"] == "unknown"
        assert result["validation_warnings"] == []

    def test_data_quality_issues_are_normalized(self):
        result = analyze_domain_features({
            "features": {},
            "data_quality_issues": [
                " Missing DNS data ",
                "Missing DNS data",
                "",
                None,
                123,
            ],
        })

        assert result["data_quality_issues"] == [
            "Missing DNS data"
        ]

    def test_invalid_data_quality_container_returns_empty_list(self):
        assert _normalize_data_quality_issues("invalid") == []
        assert _normalize_data_quality_issues(None) == []
        assert _normalize_data_quality_issues(123) == []

    def test_engine_returns_consistent_finding_structure(self):
        result = analyze_domain_features({
            "features": {
                "domain_age_days": 10,
                "nameserver_count": 0,
            },
            "feature_version": FEATURE_VERSION,
        })

        assert isinstance(result["findings"], list)

        for finding in result["findings"]:
            assert set(finding) == {
                "code",
                "title",
                "description",
                "severity",
                "score",
                "evidence",
                "recommendation",
            }

    def test_empty_features_produce_empty_findings(self):
        result = analyze_domain_features({
            "features": {},
            "feature_version": FEATURE_VERSION,
        })

        assert result["findings"] == []

    def test_multiple_findings_are_preserved(self):
        result = analyze_domain_features({
            "features": {
                "domain_age_days": 10,
                "days_until_expiration": 5,
                "nameserver_count": 0,
                "ssl_expired": True,
                "dnssec_enabled": False,
            },
            "feature_version": FEATURE_VERSION,
        })

        codes = {
            finding["code"]
            for finding in result["findings"]
        }

        assert len(codes) == 5

    def test_analyzer_version_is_present(self):
        result = analyze_domain_features({
            "features": {},
        })

        assert isinstance(result["analyzer_version"], str)
        assert result["analyzer_version"].strip()


# ---------------------------------------------------------
# CONFIGURATION CONSISTENCY
# ---------------------------------------------------------

class TestConfigurationProduction:

    def test_risk_score_limit_is_positive(self):
        assert MAX_RISK_SCORE == 100

    def test_all_rule_scores_are_valid(self):
        for code, score in RULE_SCORES.items():
            assert isinstance(code, str)
            assert code.strip()
            assert isinstance(score, int)
            assert not isinstance(score, bool)
            assert 0 <= score <= MAX_RISK_SCORE

    def test_rule_codes_are_unique(self):
        assert len(RULE_SCORES) == len(set(RULE_SCORES))

    def test_feature_version_is_defined(self):
        assert isinstance(FEATURE_VERSION, str)
        assert FEATURE_VERSION.strip()
