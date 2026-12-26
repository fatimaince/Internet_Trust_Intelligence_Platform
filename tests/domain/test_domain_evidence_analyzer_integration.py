
"""Domain Analyzer ve Evidence Builder entegrasyon testleri."""

from datetime import datetime, timezone

from modules.domain.analyzers.engine import analyze_domain_features
from modules.domain.evidence.builder import build_evidence


ANALYZED_AT = datetime(
    2026, 12, 20, 10, 5, tzinfo=timezone.utc
)


def make_feature_result():
    """Analyzer için test feature verisi oluşturur."""

    return {
        "features": {
            "domain_age_days": 5,
            "days_until_expiration": 200,
            "is_expired": False,
            "ssl_days_remaining": 200,
            "ssl_is_expired": False,
            "ssl_not_yet_valid": False,
            "ssl_validity_days": 365,
            "ssl_days_since_activation": 165,
            "has_rdap_data": True,
            "has_dns_data": True,
            "has_tls_data": True,
            "has_certificate_transparency_data": False,
        },
        "feature_version": "unknown",
        "data_quality_issues": [],
        "evidence": {
            "rdap": {
                "domain_age_days": 5,
            },
            "dns": {
                "NS": ["ns1.example.com"],
            },
        },
    }


def make_collection_result():
    """Evidence Builder için Collector biçiminde veri oluşturur."""

    return {
        "envelope": {
            "schema_version": "1.0",
            "collection_id": "11111111-1111-4111-8111-111111111111",
            "assessment_id": "22222222-2222-4222-8222-222222222222",
            "module": "domain",
            "target": "example.com",
            "sources": ["rdap", "dns", "tls"],
            "collected_at": "2026-12-20T10:00:00Z",
            "collection_status": "success",
            "raw_data": {
                "rdap": {
                    "registration_date": "2026-12-15T00:00:00Z",
                    "expiration_date": "2027-07-08T00:00:00Z",
                    "registrar": "Example Registrar",
                    "domain_age_days": 5,
                },
                "dns": {
                    "A": ["192.0.2.1"],
                    "AAAA": [],
                    "NS": ["ns1.example.com"],
                    "MX": [],
                    "TXT": [],
                },
                "tls": {
                    "issuer": "Example CA",
                    "valid_from": "2026-01-01T00:00:00Z",
                    "valid_to": "2027-01-01T00:00:00Z",
                },
            },
            "normalized_data": None,
            "analysis_result": None,
            "error": None,
        },
        "warnings": {},
        "certificate_transparency": None,
    }


class TestAnalyzerEvidenceIntegration:
    """Analyzer çıktısının Evidence Builder'a aktarılmasını test eder."""

    def test_analyzer_produces_findings_list(self):
        analysis = analyze_domain_features(make_feature_result())

        assert isinstance(analysis, dict)
        assert isinstance(analysis["findings"], list)

    def test_analyzer_findings_can_be_passed_to_evidence_builder(self):
        analysis = analyze_domain_features(make_feature_result())

        evidence = build_evidence(
            collection_result=make_collection_result(),
            findings=analysis["findings"],
            analyzed_at=ANALYZED_AT,
        )

        assert isinstance(evidence, list)

    def test_recent_domain_finding_is_preserved(self):
        analysis = analyze_domain_features(make_feature_result())

        assert any(
            finding["code"] in {
                "DOMAIN_RECENTLY_REGISTERED",
                "DOMAIN_YOUNG",
            }
            for finding in analysis["findings"]
        )

    def test_analyzer_finding_creates_matching_evidence(self):
        analysis = analyze_domain_features(make_feature_result())

        evidence = build_evidence(
            collection_result=make_collection_result(),
            findings=analysis["findings"],
            analyzed_at=ANALYZED_AT,
        )

        finding_codes = {
            finding["code"]
            for finding in analysis["findings"]
        }

        evidence_finding_codes = {
            item.finding_code
            for item in evidence
        }

        assert evidence_finding_codes.issubset(finding_codes)

    def test_evidence_uses_analyzer_finding_severity(self):
        analysis = analyze_domain_features(make_feature_result())

        evidence = build_evidence(
            collection_result=make_collection_result(),
            findings=analysis["findings"],
            analyzed_at=ANALYZED_AT,
        )

        severity_by_code = {
            finding["code"]: finding["severity"]
            for finding in analysis["findings"]
        }

        for item in evidence:
            assert item.severity == severity_by_code[item.finding_code]

    def test_analyzer_risk_result_is_not_modified(self):
        analysis = analyze_domain_features(make_feature_result())

        original_score = analysis["risk_score"]
        original_level = analysis["risk_level"]

        build_evidence(
            collection_result=make_collection_result(),
            findings=analysis["findings"],
            analyzed_at=ANALYZED_AT,
        )

        assert analysis["risk_score"] == original_score
        assert analysis["risk_level"] == original_level

    def test_no_findings_produces_no_evidence(self):
        analysis = analyze_domain_features({
            "features": {},
            "feature_version": "unknown",
            "data_quality_issues": [],
            "evidence": {},
        })

        evidence = build_evidence(
            collection_result=make_collection_result(),
            findings=analysis["findings"],
            analyzed_at=ANALYZED_AT,
        )

        assert analysis["findings"] == []
        assert evidence == []
