
"""Domain anomali tespit modülü üretim seviyesi testleri."""

import json
from copy import deepcopy

import pytest

from modules.domain.anomaly.config import (
    ANOMALY_SCORES,
    ANOMALY_THRESHOLDS,
)
from modules.domain.anomaly.detector import detect_domain_anomalies
from modules.domain.anomaly.models import Anomaly


class TestAnomalyModelProduction:

    def test_all_required_fields_are_preserved(self):
        anomaly = Anomaly(
            code="TEST_ANOMALY",
            title="Test Anomaly",
            description="Production test.",
            feature="domain_length",
            value=70,
            anomaly_type="structural",
            severity="medium",
            score=25,
            evidence={"domain_length": 70},
            recommendation="Review the domain.",
            detection_method="rule_based",
        )

        result = anomaly.to_dict()

        assert result["code"] == "TEST_ANOMALY"
        assert result["feature"] == "domain_length"
        assert result["value"] == 70
        assert result["detection_method"] == "rule_based"
        assert result["score"] == 25

    def test_empty_title_is_rejected(self):
        with pytest.raises(ValueError):
            Anomaly(
                code="TEST",
                title=" ",
                description="Test",
                feature="domain_length",
                value=70,
                anomaly_type="structural",
                severity="medium",
                score=20,
            )

    def test_invalid_recommendation_is_rejected(self):
        with pytest.raises(TypeError):
            Anomaly(
                code="TEST",
                title="Test",
                description="Test",
                feature="domain_length",
                value=70,
                anomaly_type="structural",
                severity="medium",
                score=20,
                recommendation=123,
            )

    def test_invalid_detection_method_type_is_rejected(self):
        with pytest.raises(ValueError):
            Anomaly(
                code="TEST",
                title="Test",
                description="Test",
                feature="domain_length",
                value=70,
                anomaly_type="structural",
                severity="medium",
                score=20,
                detection_method=" ",
            )

    def test_score_outside_valid_range_is_rejected(self):
        with pytest.raises(ValueError):
            Anomaly(
                code="TEST",
                title="Test",
                description="Test",
                feature="domain_length",
                value=70,
                anomaly_type="structural",
                severity="medium",
                score=101,
            )


class TestDomainAnomalyProduction:

    def test_threshold_boundaries_do_not_trigger(self):
        result = detect_domain_anomalies({
            "feature_version": "3",
            "features": {
                "domain_length": ANOMALY_THRESHOLDS["domain_length"],
                "registered_domain_entropy": (
                    ANOMALY_THRESHOLDS["registered_domain_entropy"]
                ),
                "subdomain_depth": (
                    ANOMALY_THRESHOLDS["subdomain_depth"] - 1
                ),
                "ct_available": True,
                "ct_certificate_count": (
                    ANOMALY_THRESHOLDS["ct_certificate_count"]
                ),
                "ct_recent_30_days_count": (
                    ANOMALY_THRESHOLDS["ct_recent_30_days_count"]
                ),
                "ct_wildcard_name_count": (
                    ANOMALY_THRESHOLDS["ct_wildcard_name_count"]
                ),
            }
        })

        assert result["anomaly_count"] == 0

    def test_values_above_thresholds_trigger_detection(self):
        features = {
            "domain_length": (
                ANOMALY_THRESHOLDS["domain_length"] + 1
            ),
            "registered_domain_entropy": (
                ANOMALY_THRESHOLDS["registered_domain_entropy"] + 0.1
            ),
            "subdomain_depth": (
                ANOMALY_THRESHOLDS["subdomain_depth"] + 1
            ),
            "ct_available": True,
            "ct_certificate_count": (
                ANOMALY_THRESHOLDS["ct_certificate_count"] + 1
            ),
            "ct_recent_30_days_count": (
                ANOMALY_THRESHOLDS["ct_recent_30_days_count"] + 1
            ),
            "ct_wildcard_name_count": (
                ANOMALY_THRESHOLDS["ct_wildcard_name_count"] + 1
            ),
        }

        result = detect_domain_anomalies({
            "feature_version": "3",
            "features": features,
        })

        assert result["anomaly_count"] == 7
        assert result["has_anomalies"] is True
        assert result["anomaly_score"] > 0

    def test_output_scores_match_configuration(self):
        result = detect_domain_anomalies({
            "feature_version": "3",
            "features": {
                "domain_length": 70,
                "registered_domain_entropy": 4.5,
            }
        })

        scores = {
            anomaly["code"]: anomaly["score"]
            for anomaly in result["anomalies"]
        }

        assert scores["DOMAIN_UNUSUALLY_LONG"] == (
            ANOMALY_SCORES["DOMAIN_UNUSUALLY_LONG"]
        )

        assert scores["DOMAIN_HIGH_ENTROPY"] == (
            ANOMALY_SCORES["DOMAIN_HIGH_ENTROPY"]
        )

    def test_missing_features_are_handled(self):
        result = detect_domain_anomalies({})

        assert result["anomaly_count"] == 0
        assert result["has_anomalies"] is False
        assert result["anomaly_score"] == 0
        assert result["validation_warnings"] == []

    def test_unknown_features_do_not_break_detection(self):
        result = detect_domain_anomalies({
            "feature_version": "3",
            "features": {
                "domain_length": 70,
                "unknown_feature": "some-value",
            }
        })

        assert result["anomaly_count"] == 1

    def test_data_quality_metadata_is_not_treated_as_feature(self):
        result = detect_domain_anomalies({
            "feature_version": "3",
            "features": {
                "domain_length": 20,
            },
            "evidence": {
                "registrar_name": "Example",
            },
            "data_quality_issues": [],
        })

        assert result["anomaly_count"] == 0

    def test_anomaly_results_are_json_serializable(self):
        result = detect_domain_anomalies({
            "feature_version": "3",
            "features": {
                "domain_length": 70,
                "registered_domain_entropy": 4.5,
            }
        })

        serialized = json.dumps(result)

        assert isinstance(serialized, str)

    def test_anomaly_order_is_deterministic(self):
        features = {
            "domain_length": 70,
            "registered_domain_entropy": 4.5,
            "subdomain_depth": 5,
        }

        first = detect_domain_anomalies({
            "feature_version": "3",
            "features": features,
        })
        second = detect_domain_anomalies({
            "feature_version": "3",
            "features": features,
        })

        assert first["anomalies"] == second["anomalies"]

    def test_repeated_calls_do_not_mutate_input(self):
        feature_result = {
            "feature_version": "3",
            "features": {
                "domain_length": 70,
                "registered_domain_entropy": 4.5,
            }
        }
        original = deepcopy(feature_result)

        detect_domain_anomalies(feature_result)
        detect_domain_anomalies(feature_result)

        assert feature_result == original

    def test_large_values_are_capped_at_100(self):
        result = detect_domain_anomalies({
            "feature_version": "3",
            "features": {
                "domain_length": 1000,
                "registered_domain_entropy": 10,
                "subdomain_depth": 100,
                "ct_available": True,
                "ct_certificate_count": 1000,
                "ct_recent_30_days_count": 1000,
                "ct_wildcard_name_count": 1000,
            }
        })

        assert isinstance(result["anomaly_score"], int)
        assert 0 <= result["anomaly_score"] <= 100

    def test_invalid_feature_values_are_handled_safely(self):
        result = detect_domain_anomalies({
            "feature_version": "3",
            "features": {
                "domain_length": "invalid",
                "registered_domain_entropy": None,
                "subdomain_depth": [],
            }
        })

        assert isinstance(result, dict)
        assert result["anomaly_count"] == 0

    def test_result_contains_required_fields(self):
        result = detect_domain_anomalies({
            "feature_version": "3",
            "features": {
                "domain_length": 70,
            }
        })

        required_fields = {
            "anomalies",
            "anomaly_count",
            "anomaly_score",
            "anomaly_level",
            "validation_warnings",
        }

        assert required_fields.issubset(result.keys())
