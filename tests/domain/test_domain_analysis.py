
"""Domain analiz algoritması için birim testleri."""

import pytest

from modules.domain.analyzers.engine import analyze_domain_features
from modules.domain.analyzers.findings import Finding
from modules.domain.analyzers.rules import evaluate_domain_rules


def finding_codes(features):
    """Analiz sonucundaki bulgu kodlarını döndürür."""
    return {
        finding.code
        for finding in evaluate_domain_rules(features)
    }


class TestDomainRules:

    def test_recently_registered_domain(self):
        findings = finding_codes({"domain_age_days": 15})
        assert "DOMAIN_RECENTLY_REGISTERED" in findings

    def test_young_domain(self):
        findings = finding_codes({"domain_age_days": 90})
        assert "DOMAIN_YOUNG" in findings

    def test_old_domain_has_no_age_finding(self):
        findings = finding_codes({"domain_age_days": 500})
        assert "DOMAIN_RECENTLY_REGISTERED" not in findings
        assert "DOMAIN_YOUNG" not in findings

    def test_expired_domain(self):
        findings = finding_codes({"days_until_expiration": -1})
        assert "DOMAIN_EXPIRED" in findings

    def test_domain_expiring_soon(self):
        findings = finding_codes({"days_until_expiration": 5})
        assert "DOMAIN_EXPIRING_SOON" in findings

    def test_domain_expiration_warning(self):
        findings = finding_codes({"days_until_expiration": 20})
        assert "DOMAIN_EXPIRING_WARNING" in findings

    def test_domain_with_sufficient_expiration(self):
        findings = finding_codes({"days_until_expiration": 90})
        assert "DOMAIN_EXPIRED" not in findings
        assert "DOMAIN_EXPIRING_SOON" not in findings
        assert "DOMAIN_EXPIRING_WARNING" not in findings

    def test_no_nameservers(self):
        findings = finding_codes({"nameserver_count": 0})
        assert "DNS_NO_NAMESERVERS" in findings

    def test_single_nameserver(self):
        findings = finding_codes({"nameserver_count": 1})
        assert "DNS_SINGLE_NAMESERVER" in findings

    def test_multiple_nameservers(self):
        findings = finding_codes({"nameserver_count": 3})
        assert "DNS_NO_NAMESERVERS" not in findings
        assert "DNS_SINGLE_NAMESERVER" not in findings

    def test_expired_ssl_certificate(self):
        findings = finding_codes({"ssl_expired": True})
        assert "SSL_CERTIFICATE_EXPIRED" in findings

    def test_invalid_ssl_certificate(self):
        findings = finding_codes({
            "ssl_expired": False,
            "ssl_valid": False,
        })
        assert "SSL_CERTIFICATE_INVALID" in findings

    def test_expired_ssl_has_precedence(self):
        findings = finding_codes({
            "ssl_expired": True,
            "ssl_valid": False,
        })
        assert "SSL_CERTIFICATE_EXPIRED" in findings
        assert "SSL_CERTIFICATE_INVALID" not in findings

    def test_ssl_certificate_expiring_soon(self):
        findings = finding_codes({
            "ssl_expired": False,
            "ssl_valid": True,
            "certificate_days_remaining": 10,
        })
        assert "SSL_CERTIFICATE_EXPIRING_SOON" in findings

    def test_dnssec_disabled(self):
        findings = finding_codes({"dnssec_enabled": False})
        assert "DNSSEC_DISABLED" in findings

    def test_dnssec_enabled(self):
        findings = finding_codes({"dnssec_enabled": True})
        assert "DNSSEC_DISABLED" not in findings

    def test_invalid_numeric_values_are_ignored(self):
        findings = finding_codes({
            "domain_age_days": -10,
            "nameserver_count": -1,
            "days_until_expiration": "unknown",
        })
        assert findings == set()

    def test_boolean_is_not_accepted_as_numeric(self):
        findings = finding_codes({
            "domain_age_days": True,
            "nameserver_count": False,
        })
        assert findings == set()

    def test_non_finite_numeric_values_are_ignored(self):
        findings = finding_codes({
            "domain_age_days": float("nan"),
            "nameserver_count": float("inf"),
            "days_until_expiration": float("-inf"),
        })
        assert findings == set()

    def test_multiple_findings_can_be_generated(self):
        findings = finding_codes({
            "domain_age_days": 10,
            "days_until_expiration": 5,
            "nameserver_count": 0,
            "ssl_expired": True,
            "dnssec_enabled": False,
        })

        assert {
            "DOMAIN_RECENTLY_REGISTERED",
            "DOMAIN_EXPIRING_SOON",
            "DNS_NO_NAMESERVERS",
            "SSL_CERTIFICATE_EXPIRED",
            "DNSSEC_DISABLED",
        }.issubset(findings)


class TestFinding:

    def test_finding_creation(self):
        finding = Finding(
            code="TEST_FINDING",
            title="Test Finding",
            description="Test description",
            severity="high",
            score=25,
        )

        assert finding.code == "TEST_FINDING"
        assert finding.severity == "high"
        assert finding.score == 25

    def test_finding_to_dict(self):
        finding = Finding(
            code="TEST_FINDING",
            title="Test Finding",
            description="Test description",
            severity="medium",
            score=15,
            evidence={"domain_age_days": 20},
            recommendation="Check the domain.",
        )

        result = finding.to_dict()

        assert isinstance(result, dict)
        assert result["code"] == "TEST_FINDING"
        assert result["evidence"]["domain_age_days"] == 20

    @pytest.mark.parametrize(
        "severity",
        ["invalid", "", "unknown"],
    )
    def test_invalid_severity(self, severity):
        with pytest.raises(ValueError):
            Finding(
                code="TEST",
                title="Test",
                description="Description",
                severity=severity,
            )

    @pytest.mark.parametrize(
        "score",
        [-1, 1.5, True, "10"],
    )
    def test_invalid_score(self, score):
        with pytest.raises((ValueError, TypeError)):
            Finding(
                code="TEST",
                title="Test",
                description="Description",
                severity="low",
                score=score,
            )


class TestDomainAnalysisEngine:

    def test_engine_returns_expected_structure(self):
        result = analyze_domain_features({
            "features": {
                "domain_age_days": 10,
                "nameserver_count": 0,
            },
            "feature_version": "3",
            "data_quality_issues": [],
            "evidence": {},
        })

        assert isinstance(result, dict)
        assert "findings" in result
        assert "feature_version" in result
        assert "analyzer_version" in result
        assert "data_quality_issues" in result
        assert "validation_warnings" in result

    def test_engine_generates_findings(self):
        result = analyze_domain_features({
            "features": {
                "domain_age_days": 10,
            },
            "feature_version": "3",
        })

        codes = {
            finding["code"]
            for finding in result["findings"]
        }

        assert "DOMAIN_RECENTLY_REGISTERED" in codes

    def test_engine_accepts_flat_features(self):
        result = analyze_domain_features({
            "domain_age_days": 10,
            "feature_version": "3",
        })

        codes = {
            finding["code"]
            for finding in result["findings"]
        }

        assert "DOMAIN_RECENTLY_REGISTERED" in codes

    def test_engine_rejects_invalid_input(self):
        with pytest.raises(TypeError):
            analyze_domain_features(None)

    def test_engine_normalizes_data_quality_issues(self):
        result = analyze_domain_features({
            "features": {},
            "data_quality_issues": [
                " Missing DNS data ",
                "Missing DNS data",
                "",
                None,
            ],
        })

        assert result["data_quality_issues"] == [
            "Missing DNS data"
        ]

    def test_engine_detects_unsupported_feature_version(self):
        result = analyze_domain_features({
            "features": {},
            "feature_version": "999",
        })

        assert (
            "UNSUPPORTED_FEATURE_VERSION:999"
            in result["validation_warnings"]
        )

    def test_empty_features_return_no_findings(self):
        result = analyze_domain_features({
            "features": {},
            "feature_version": "3",
        })

        assert result["findings"] == []
