import pytest

from modules.domain.anomaly import detector


def test_extract_features_rejects_non_mapping():
    features, evidence, issues, version = detector._extract_features(None)

    assert features == {}
    assert evidence == {}
    assert issues == ["Feature result must be a mapping."]
    assert version is None


def test_extract_features_rejects_non_mapping_features():
    result = {
        "features": [],
        "feature_version": "3",
    }

    features, evidence, issues, version = detector._extract_features(result)

    assert features == {}
    assert evidence == {}
    assert issues == ["The 'features' field must be a mapping."]
    assert version == "3"


def test_extract_features_replaces_invalid_evidence_and_issues():
    result = {
        "features": {"domain_length": 10},
        "evidence": [],
        "data_quality_issues": "invalid",
        "feature_version": "3",
    }

    features, evidence, issues, version = detector._extract_features(result)

    assert features == {"domain_length": 10}
    assert evidence == {}
    assert issues == ["data_quality_issues must be a list."]
    assert version == "3"


def test_extract_features_converts_issue_items_to_strings():
    result = {
        "features": {"domain_length": 10},
        "evidence": {"source": "test"},
        "data_quality_issues": [123, None],
    }

    features, evidence, issues, version = detector._extract_features(result)

    assert features == {"domain_length": 10}
    assert evidence == {"source": "test"}
    assert issues == ["123", "None"]
    assert version is None


@pytest.mark.parametrize("value", [True, False, "true", None])
def test_is_number_rejects_non_numeric_values(value):
    assert detector._is_number(value) is False


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_is_number_rejects_non_finite_values(value):
    assert detector._is_number(value) is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [(0, True), (10, True), (-10, True), (1.5, True)],
)
def test_is_number_accepts_finite_numbers(value, expected):
    assert detector._is_number(value) is expected


def test_validate_features_reports_invalid_boolean():
    warnings = detector._validate_features({"is_idn": "yes"})

    assert "INVALID_BOOLEAN:is_idn" in warnings


def test_validate_features_reports_invalid_numeric():
    warnings = detector._validate_features({"domain_length": "bad"})

    assert "INVALID_NUMBER:domain_length" in warnings


def test_validate_features_reports_negative_non_negative_value():
    warnings = detector._validate_features({"domain_length": -1})

    assert "NEGATIVE_VALUE:domain_length" in warnings


def test_validate_features_reports_non_integer_value():
    warnings = detector._validate_features({"domain_length": 10.5})

    assert "NON_INTEGER_VALUE:domain_length" in warnings


def test_validate_features_reports_multiple_ct_inconsistencies():
    warnings = detector._validate_features({
        "ct_recent_30_days_count": 10,
        "ct_recent_90_days_count": 5,
        "ct_wildcard_name_count": 5,
        "ct_unique_name_count": 2,
        "ct_latest_certificate_age_days": 20,
        "ct_oldest_certificate_age_days": 10,
    })

    assert (
        "FEATURE_INCONSISTENCY:ct_recent_30_days_count>ct_recent_90_days_count"
        in warnings
    )
    assert (
        "FEATURE_INCONSISTENCY:ct_wildcard_name_count>ct_unique_name_count"
        in warnings
    )
    assert (
        "FEATURE_INCONSISTENCY:ct_latest_certificate_age_days>ct_oldest_certificate_age_days"
        in warnings
    )


def test_validate_features_reports_dns_subtotal_inconsistency():
    warnings = detector._validate_features({
        "dns_record_count": 2,
        "dns_a_record_count": 1,
        "dns_aaaa_record_count": 1,
        "dns_ns_record_count": 1,
        "dns_mx_record_count": 0,
        "dns_txt_record_count": 0,
    })

    assert "FEATURE_INCONSISTENCY:dns_record_subtotal" in warnings


def test_validate_features_ignores_incomplete_dns_totals():
    warnings = detector._validate_features({
        "dns_record_count": 2,
        "dns_a_record_count": 1,
        "dns_aaaa_record_count": None,
    })

    assert "FEATURE_INCONSISTENCY:dns_record_subtotal" not in warnings


def test_detect_registration_skips_unavailable_rdap():
    anomalies = []

    detector._detect_registration({
        "rdap_available": False,
        "domain_age_days": 1,
        "days_until_expiration": 1,
    }, anomalies)

    assert anomalies == []


def test_detect_registration_skips_invalid_values():
    anomalies = []

    detector._detect_registration({
        "rdap_available": True,
        "domain_age_days": "invalid",
        "days_until_expiration": float("nan"),
    }, anomalies)

    assert anomalies == []


def test_detect_registration_detects_new_domain_and_expiration():
    anomalies = []

    detector._detect_registration({
        "rdap_available": True,
        "domain_age_days": 1,
        "days_until_expiration": 1,
    }, anomalies)

    codes = {item.code for item in anomalies}
    assert "NEW_DOMAIN" in codes
    assert "DOMAIN_EXPIRATION_SOON" in codes


def test_detect_registration_does_not_flag_negative_expiration():
    anomalies = []

    detector._detect_registration({
        "rdap_available": True,
        "domain_age_days": 500,
        "days_until_expiration": -1,
    }, anomalies)

    assert "DOMAIN_EXPIRATION_SOON" not in {
        item.code for item in anomalies
    }


def test_detect_dns_skips_unavailable_source():
    anomalies = []

    detector._detect_dns({
        "dns_available": False,
        "dns_record_count": 1000,
    }, anomalies)

    assert anomalies == []


def test_detect_dns_skips_invalid_count():
    anomalies = []

    detector._detect_dns({
        "dns_available": True,
        "dns_record_count": "invalid",
    }, anomalies)

    assert anomalies == []


def test_detect_dns_detects_high_record_volume():
    anomalies = []

    detector._detect_dns({
        "dns_available": True,
        "dns_record_count": detector.ANOMALY_THRESHOLDS["dns_record_count"] + 1,
    }, anomalies)

    assert "DNS_RECORD_VOLUME_HIGH" in {item.code for item in anomalies}


def test_detect_tls_skips_unavailable_source():
    anomalies = []

    detector._detect_tls({
        "tls_available": False,
        "ssl_is_expired": True,
        "ssl_not_yet_valid": True,
        "ssl_validity_days": 1,
    }, anomalies)

    assert anomalies == []


def test_detect_tls_detects_not_yet_valid_certificate():
    anomalies = []

    detector._detect_tls({
        "tls_available": True,
        "ssl_not_yet_valid": True,
    }, anomalies)

    assert "TLS_CERTIFICATE_NOT_YET_VALID" in {
        item.code for item in anomalies
    }


@pytest.mark.parametrize("validity", [-1, 10000])
def test_detect_tls_detects_unusual_validity(validity):
    anomalies = []

    detector._detect_tls({
        "tls_available": True,
        "ssl_validity_days": validity,
    }, anomalies)

    assert "TLS_VALIDITY_UNUSUAL" in {
        item.code for item in anomalies
    }


def test_detect_tls_ignores_normal_validity():
    anomalies = []

    detector._detect_tls({
        "tls_available": True,
        "ssl_validity_days": 90,
    }, anomalies)

    assert "TLS_VALIDITY_UNUSUAL" not in {
        item.code for item in anomalies
    }


def test_detect_ct_skips_unavailable_source():
    anomalies = []

    detector._detect_ct({
        "ct_available": False,
        "ct_certificate_count": 1000,
        "ct_recent_30_days_count": 1000,
    }, anomalies)

    assert anomalies == []


def test_detect_ct_ignores_zero_total_for_activity_ratio():
    anomalies = []

    detector._detect_ct({
        "ct_available": True,
        "ct_certificate_count": 0,
        "ct_recent_30_days_count": 0,
    }, anomalies)

    assert "CT_RECENT_ACTIVITY_CONCENTRATED" not in {
        item.code for item in anomalies
    }


def test_detect_ct_ignores_recent_count_greater_than_total_for_ratio():
    anomalies = []

    detector._detect_ct({
        "ct_available": True,
        "ct_certificate_count": 2,
        "ct_recent_30_days_count": 5,
    }, anomalies)

    assert "CT_RECENT_ACTIVITY_CONCENTRATED" not in {
        item.code for item in anomalies
    }


def test_detect_ct_does_not_flag_issuer_diversity_alone():
    anomalies = []

    detector._detect_ct({
        "ct_available": True,
        "ct_unique_issuer_count": (
            detector.ANOMALY_THRESHOLDS["ct_issuer_count"] + 1
        ),
    }, anomalies)

    assert "CT_ISSUER_DIVERSITY_HIGH" not in {
        item.code for item in anomalies
    }


def test_detect_ct_detects_new_domain_certificate_burst():
    anomalies = []

    detector._detect_ct({
        "ct_available": True,
        "domain_age_days": 1,
        "ct_recent_30_days_count": (
            detector.ANOMALY_THRESHOLDS["ct_recent_30_days_count"] + 1
        ),
    }, anomalies)

    assert "NEW_DOMAIN_CERTIFICATE_BURST" in {
        item.code for item in anomalies
    }


def test_detect_ct_does_not_detect_burst_for_old_domain():
    anomalies = []

    detector._detect_ct({
        "ct_available": True,
        "domain_age_days": 1000,
        "ct_recent_30_days_count": (
            detector.ANOMALY_THRESHOLDS["ct_recent_30_days_count"] + 1
        ),
    }, anomalies)

    assert "NEW_DOMAIN_CERTIFICATE_BURST" not in {
        item.code for item in anomalies
    }


def test_calculate_risk_score_empty_list():
    assert detector._calculate_risk_score([]) == 0


def test_calculate_risk_score_uses_maximum_within_group():
    first = detector.Anomaly(
        code="A",
        title="A",
        description="A",
        feature="domain_length",
        value=10,
        anomaly_type="same",
        severity="medium",
        score=20,
    )
    second = detector.Anomaly(
        code="B",
        title="B",
        description="B",
        feature="domain_length",
        value=20,
        anomaly_type="same",
        severity="high",
        score=50,
    )

    assert detector._calculate_risk_score([first, second]) == 50


def test_calculate_confidence_marks_unavailable_source(monkeypatch):
    monkeypatch.setattr(
        detector,
        "FEATURE_GROUPS",
        {
            "test_group": {
                "source": "test_available",
                "features": ["feature_a"],
            }
        },
    )
    monkeypatch.setattr(detector, "SOURCE_WEIGHTS", {"test_available": 1})

    level, score, status = detector._calculate_confidence({
        "test_available": False,
    })

    assert level == "low"
    assert score == 0
    assert status["test_group"] == {
        "available": False,
        "coverage": None,
        "status": "source_unavailable",
    }


def test_calculate_confidence_handles_empty_feature_group(monkeypatch):
    monkeypatch.setattr(
        detector,
        "FEATURE_GROUPS",
        {
            "empty_group": {
                "source": "always",
                "features": [],
            }
        },
    )
    monkeypatch.setattr(detector, "SOURCE_WEIGHTS", {"always": 1})

    level, score, status = detector._calculate_confidence({})

    assert level == "low"
    assert score == 0
    assert status["empty_group"]["coverage"] == 0
    assert status["empty_group"]["status"] == "partial"


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, "low"),
        (24, "low"),
        (25, "medium"),
        (49, "medium"),
        (50, "high"),
        (74, "high"),
        (75, "critical"),
        (100, "critical"),
    ],
)
def test_get_anomaly_level_boundaries(score, expected):
    assert detector._get_anomaly_level(score) == expected


def test_detect_domain_anomalies_non_mapping_input():
    result = detector.detect_domain_anomalies(None)

    assert result["anomaly_count"] == 0
    assert result["data_quality_issues"] == [
        "Feature result must be a mapping."
    ]


def test_detect_domain_anomalies_non_mapping_features():
    result = detector.detect_domain_anomalies({
        "features": [],
        "feature_version": "3",
    })

    assert result["anomaly_count"] == 0
    assert result["data_quality_issues"] == [
        "The 'features' field must be a mapping."
    ]


def test_detect_domain_anomalies_missing_version_with_features():
    result = detector.detect_domain_anomalies({
        "features": {"domain_length": 10},
    })

    assert "FEATURE_VERSION_MISSING" in result["validation_warnings"]


def test_detect_domain_anomalies_quality_issue_reduces_confidence():
    clean = detector.detect_domain_anomalies({
        "feature_version": "3",
        "features": {},
    })
    flagged = detector.detect_domain_anomalies({
        "feature_version": "3",
        "features": {},
        "data_quality_issues": ["test issue"],
    })

    assert flagged["confidence_score"] <= clean["confidence_score"]
    assert flagged["data_quality_issues"] == ["test issue"]


def test_detect_domain_anomalies_invalid_version_forces_low_confidence():
    result = detector.detect_domain_anomalies({
        "feature_version": "999",
        "features": {"domain_length": 10},
    })

    assert result["analysis_confidence"] == "low"
    assert result["confidence_score"] == 0
    assert result["anomaly_count"] == 0


def test_detect_domain_anomalies_includes_feature_version():
    result = detector.detect_domain_anomalies({
        "feature_version": "3",
        "features": {},
    })

    assert result["feature_version"] == "3"
    assert result["detector_version"] == detector.ANOMALY_DETECTOR_VERSION


def test_quality_warning_downgrades_confidence_to_medium(monkeypatch):
    monkeypatch.setattr(
        detector,
        "_calculate_confidence",
        lambda features: ("high", 0.5, {}),
    )
    monkeypatch.setattr(
        detector,
        "CONFIDENCE_LEVELS",
        {"medium": 0.3, "high": 0.6},
    )

    result = detector.detect_domain_anomalies({
        "feature_version": "3",
        "features": {},
        "data_quality_issues": ["test issue"],
    })

    assert result["confidence_score"] == 0.425
    assert result["analysis_confidence"] == "medium"
