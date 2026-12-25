
from datetime import datetime, timezone
from uuid import uuid4

from modules.domain.targets import parse_target
from modules.domain.collector import DomainCollector
from modules.domain.cleaner import clean_domain_raw_data
from modules.domain.feature_engineering import engineer_domain_features
from modules.domain.providers.base import ProviderResult
from modules.domain.analyzers import analyze_domain_features


class FakeProvider:
    def __init__(self, source, data):
        self.source = source
        self.data = data

    def collect(self, domain):
        return ProviderResult(
            source=self.source,
            success=True,
            data=self.data,
        )


def test_domain_collection_cleaning_and_feature_pipeline():
    collector = DomainCollector(
        rdap_provider=FakeProvider(
            "rdap",
            {
                "registration_date": "2020-01-01T00:00:00Z",
                "expiration_date": "2027-01-01T00:00:00Z",
                "registrar": " Example Registrar ",
                "domain_age_days": None,
            },
        ),
        dns_provider=FakeProvider(
            "dns",
            {
                "A": [" 93.184.216.34 ", "93.184.216.34"],
                "AAAA": [],
                "NS": [" ns1.example.com "],
                "MX": [" mail.example.com "],
                "TXT": [],
            },
        ),
        tls_provider=FakeProvider(
            "tls",
            {
                "issuer": " Example CA ",
                "valid_from": "2025-01-01T00:00:00Z",
                "valid_to": "2027-01-01T00:00:00Z",
            },
        ),
        ct_provider=FakeProvider(
            "certificate_transparency",
            {"certificates": []},
        ),
    )

    # 1. Data Collection
    collection_result = collector.collect(
        "example.com",
        str(uuid4()),
    )

    assert collection_result["envelope"]["collection_status"] == "success"

    # 2. Data Cleaning
    raw_data = collection_result["envelope"]["raw_data"]
    cleaned_data = clean_domain_raw_data(raw_data)

    assert cleaned_data["rdap"]["registrar"] == "Example Registrar"
    assert cleaned_data["tls"]["issuer"] == "Example CA"
    assert cleaned_data["dns"]["A"] == ["93.184.216.34"]

    # 3. Feature Engineering
    feature_result = engineer_domain_features(
        cleaned_data=cleaned_data,
        target=parse_target("example.com"),
        collection_result=collection_result,
        reference_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )

    features = feature_result["features"]
    evidence = feature_result["evidence"]

    assert feature_result["feature_version"] == "3"

    assert features["domain_age_days"] == 2192
    assert evidence["domain_age_category"] == "old"

    assert features["dns_record_count"] == 3
    assert features["has_mx_record"] is True
    assert features["has_ns_record"] is True

    assert features["is_expired"] is False
    assert features["ssl_is_expired"] is False

    # 4. Domain Analysis
    analysis_result = analyze_domain_features(feature_result)

    assert analysis_result["feature_version"] == "3"
    assert 0 <= analysis_result["risk_score"] <= 100

    assert analysis_result["risk_level"] in {
        "low",
        "medium",
        "high",
        "critical",
    }

    assert isinstance(analysis_result["summary"], str)
    assert isinstance(analysis_result["findings"], list)
    assert isinstance(analysis_result["evidence"], dict)
    assert isinstance(analysis_result["data_quality_issues"], list)

    # 5. Analysis confidence
    assert analysis_result["analysis_confidence"] in {
        "low",
        "medium",
        "high",
    }

    # 6. Score breakdown
    assert isinstance(analysis_result["score_breakdown"], dict)

    # 7. Source coverage
    assert isinstance(analysis_result["source_coverage"], dict)

    assert set(analysis_result["source_coverage"]) >= {
        "score",
        "available",
        "unavailable",
        "unknown",
    }
