"""Domain anomali tespit modülünün testleri."""

import pytest

from modules.domain.anomaly import Anomaly, detect_domain_anomalies


def make_features(**overrides):
    """Testler için geçerli bir feature engineering çıktısı oluşturur."""
    result = {
        "feature_version": "3",
        "features": {
            "domain_age_days": 500,
            "days_until_expiration": 200,
            "is_expired": False,
            "rdap_available": True,
            "dns_available": True,
            "tls_available": True,
            "ct_available": True,
            "ssl_days_remaining": 200,
            "ssl_is_expired": False,
            "ssl_not_yet_valid": False,
            "ssl_validity_days": 90,
            "ssl_days_since_activation": 20,
            "dns_record_count": 5,
            "dns_a_record_count": 1,
            "dns_aaaa_record_count": 1,
            "dns_ns_record_count": 1,
            "dns_mx_record_count": 1,
            "dns_txt_record_count": 1,
            "has_mx_record": True,
            "has_ns_record": True,
            "has_spf": True,
            "domain_length": 15,
            "domain_label_count": 2,
            "subdomain_depth": 0,
            "registered_domain_length": 10,
            "registered_domain_entropy": 2.5,
            "is_idn": False,
            "ct_certificate_count": 5,
            "ct_unique_issuer_count": 2,
            "ct_latest_certificate_age_days": 10,
            "ct_oldest_certificate_age_days": 100,
            "ct_recent_30_days_count": 1,
            "ct_recent_90_days_count": 2,
            "ct_wildcard_name_count": 0,
            "ct_unique_name_count": 3,
        },
        "evidence": {},
        "data_quality_issues": [],
    }

    result["features"].update(overrides)
    return result


def anomaly_codes(result):
    """Tespit edilen anomali kodlarını küme olarak döndürür."""
    return {item["code"] for item in result["anomalies"]}


def test_normal_domain_has_no_anomalies():
    result = detect_domain_anomalies(make_features())

    assert result["has_anomalies"] is False
    assert result["anomaly_count"] == 0
    assert result["anomaly_score"] == 0
    assert result["anomaly_level"] == "low"


def test_high_entropy_and_idn_combination_detected():
    result = detect_domain_anomalies(
        make_features(
            registered_domain_entropy=4.2,
            is_idn=True,
        )
    )

    codes = anomaly_codes(result)

    assert "DOMAIN_HIGH_ENTROPY" in codes
    assert "IDN_HIGH_ENTROPY_COMBINATION" in codes
    assert result["anomaly_score"] > 0


def test_deep_subdomain_and_entropy_detected():
    result = detect_domain_anomalies(
        make_features(
            subdomain_depth=5,
            registered_domain_entropy=4.1,
        )
    )

    codes = anomaly_codes(result)

    assert "DOMAIN_DEEP_SUBDOMAIN" in codes
    assert "DEEP_SUBDOMAIN_HIGH_ENTROPY" in codes


def test_ct_rules_skipped_when_ct_unavailable():
    result = detect_domain_anomalies(
        make_features(
            ct_available=False,
            ct_certificate_count=500,
            ct_recent_30_days_count=100,
            ct_recent_90_days_count=200,
            ct_wildcard_name_count=50,
        )
    )

    codes = anomaly_codes(result)

    assert "CT_CERTIFICATE_VOLUME_HIGH" not in codes
    assert "CT_RECENT_CERTIFICATE_BURST" not in codes
    assert "CT_WILDCARD_VOLUME_HIGH" not in codes


def test_dns_rules_skipped_when_dns_unavailable():
    result = detect_domain_anomalies(
        make_features(
            dns_available=False,
            dns_record_count=100,
        )
    )

    assert "DNS_RECORD_VOLUME_HIGH" not in anomaly_codes(result)


def test_tls_expiration_detected_only_when_tls_available():
    unavailable = detect_domain_anomalies(
        make_features(
            tls_available=False,
            ssl_is_expired=True,
        )
    )

    available = detect_domain_anomalies(
        make_features(
            tls_available=True,
            ssl_is_expired=True,
        )
    )

    assert "TLS_CERTIFICATE_EXPIRED" not in anomaly_codes(unavailable)
    assert "TLS_CERTIFICATE_EXPIRED" in anomaly_codes(available)


def test_recent_certificate_activity_ratio_detected():
    result = detect_domain_anomalies(
        make_features(
            ct_certificate_count=30,
            ct_recent_30_days_count=25,
            ct_recent_90_days_count=27,
        )
    )

    assert (
        "CT_RECENT_ACTIVITY_CONCENTRATED"
        in anomaly_codes(result)
    )


def test_new_domain_with_recent_ct_burst_detected():
    result = detect_domain_anomalies(
        make_features(
            domain_age_days=10,
            ct_recent_30_days_count=25,
            ct_recent_90_days_count=28,
            ct_certificate_count=30,
        )
    )

    codes = anomaly_codes(result)

    assert "NEW_DOMAIN" in codes
    assert "NEW_DOMAIN_CERTIFICATE_BURST" in codes


def test_negative_expiration_value_is_valid():
    result = detect_domain_anomalies(
        make_features(days_until_expiration=-5)
    )

    assert (
        "INVALID_NUMBER:days_until_expiration"
        not in result["validation_warnings"]
    )


def test_invalid_boolean_is_reported():
    result = detect_domain_anomalies(
        make_features(is_idn="false")
    )

    assert "INVALID_BOOLEAN:is_idn" in result["validation_warnings"]


def test_nan_is_rejected_as_invalid_number():
    result = detect_domain_anomalies(
        make_features(registered_domain_entropy=float("nan"))
    )

    assert (
        "INVALID_NUMBER:registered_domain_entropy"
        in result["validation_warnings"]
    )


def test_inconsistent_ct_counts_are_reported():
    result = detect_domain_anomalies(
        make_features(
            ct_recent_30_days_count=10,
            ct_recent_90_days_count=5,
        )
    )

    assert (
        "FEATURE_INCONSISTENCY:ct_recent_30_days_count>ct_recent_90_days_count"
        in result["validation_warnings"]
    )


def test_unsupported_feature_version_does_not_run_rules():
    features = make_features(
        domain_length=100,
        registered_domain_entropy=4.8,
    )
    features["feature_version"] = "999"

    result = detect_domain_anomalies(features)

    assert result["anomaly_count"] == 0
    assert result["analysis_confidence"] == "low"
    assert (
        "UNSUPPORTED_FEATURE_VERSION:999"
        in result["validation_warnings"]
    )


def test_flat_feature_mapping_without_version_is_supported():
    features = make_features()["features"]

    result = detect_domain_anomalies(features)

    assert result["anomaly_count"] == 0
    assert "FEATURE_VERSION_MISSING" in result["validation_warnings"]


def test_result_contains_expected_public_keys():
    result = detect_domain_anomalies(make_features())

    expected = {
        "anomaly_score",
        "anomaly_level",
        "has_anomalies",
        "anomaly_count",
        "summary",
        "anomalies",
        "analysis_confidence",
        "feature_coverage",
        "feature_group_status",
        "data_quality_issues",
        "validation_warnings",
        "detector_version",
    }

    assert expected.issubset(result.keys())


def test_anomaly_model_rejects_invalid_score():
    with pytest.raises(ValueError):
        Anomaly(
            code="TEST",
            title="Test",
            description="Test anomaly",
            feature="domain_length",
            value=100,
            anomaly_type="domain_structure",
            severity="high",
            score=101,
        )


def test_anomaly_model_serializes_to_dict():
    anomaly = Anomaly(
        code="TEST",
        title="Test",
        description="Test anomaly",
        feature="domain_length",
        value=100,
        anomaly_type="domain_structure",
        severity="medium",
        score=20,
    )

    result = anomaly.to_dict()

    assert result["code"] == "TEST"
    assert result["score"] == 20
    assert result["evidence"] == {}
