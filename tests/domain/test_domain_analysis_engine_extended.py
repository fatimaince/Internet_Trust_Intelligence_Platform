from types import SimpleNamespace

import pytest

from modules.domain.analyzers import engine


def finding(score=None, severity=None, code="TEST", title="Test finding"):
    return SimpleNamespace(
        score=score,
        severity=severity,
        code=code,
        title=title,
    )


class TestRiskScoreExtended:

    @pytest.mark.parametrize(
        "scores, expected",
        [
            ([10, 20], 30),
            ([100, 20], 100),
            ([0, -10, 20], 20),
            ([True, False, "10", None], 0),
            ([10.4, 10.4], 21),
            ([float("nan"), float("inf"), -float("inf")], 0),
            ([25.5, 24.5], 50),
        ],
    )
    def test_calculate_risk_score_boundaries(self, scores, expected):
        findings = [finding(score=value) for value in scores]
        assert engine._calculate_risk_score(findings) == expected

    def test_calculate_risk_score_stops_at_100(self):
        findings = [
            finding(score=60),
            finding(score=50),
            finding(score=10),
        ]
        assert engine._calculate_risk_score(findings) == 100

    def test_calculate_risk_score_ignores_missing_score(self):
        findings = [
            SimpleNamespace(),
            finding(score=20),
        ]
        assert engine._calculate_risk_score(findings) == 20


class TestRiskLevelExtended:

    @pytest.mark.parametrize(
        "score, expected",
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
    def test_score_risk_level_boundaries(self, score, expected):
        assert engine._get_score_risk_level(score) == expected

    def test_severity_can_raise_risk_level(self):
        result = engine._get_risk_level(
            0, [finding(score=1, severity="critical")]
        )
        assert result == "critical"

    def test_score_can_raise_risk_level(self):
        result = engine._get_risk_level(
            80, [finding(score=1, severity="low")]
        )
        assert result == "critical"

    def test_invalid_severity_does_not_raise_risk(self):
        result = engine._get_risk_level(
            0,
            [
                finding(severity=None),
                finding(severity=123),
                finding(severity="unknown"),
            ],
        )
        assert result == "low"


class TestFiniteNumberExtended:

    @pytest.mark.parametrize(
        "value, expected",
        [
            (0, True),
            (10, True),
            (-10, True),
            (1.5, True),
            (True, False),
            (False, False),
            ("10", False),
            (None, False),
            (float("nan"), False),
            (float("inf"), False),
            (-float("inf"), False),
            ([], False),
        ],
    )
    def test_finite_number_validation(self, value, expected):
        assert engine._is_finite_number(value) is expected

    def test_very_large_integer_is_rejected_safely(self):
        assert engine._is_finite_number(10 ** 10000) is False


class TestFeatureValidationExtended:

    def test_boolean_feature_rejects_non_boolean_value(self, monkeypatch):
        monkeypatch.setattr(engine, "BOOLEAN_FEATURES", {"enabled"})
        warnings = engine._validate_features({"enabled": 1})
        assert warnings == ["INVALID_BOOLEAN_FEATURE:enabled"]

    def test_boolean_feature_accepts_true_and_false(self, monkeypatch):
        monkeypatch.setattr(engine, "BOOLEAN_FEATURES", {"enabled"})
        assert engine._validate_features({"enabled": True}) == []
        assert engine._validate_features({"enabled": False}) == []

    def test_boolean_feature_accepts_none(self, monkeypatch):
        monkeypatch.setattr(engine, "BOOLEAN_FEATURES", {"enabled"})
        assert engine._validate_features({"enabled": None}) == []

    def test_non_negative_feature_rejects_negative_value(self, monkeypatch):
        monkeypatch.setattr(
            engine, "NON_NEGATIVE_NUMERIC_FEATURES", {"age"}
        )
        monkeypatch.setattr(engine, "SIGNED_NUMERIC_FEATURES", set())
        monkeypatch.setattr(engine, "BOOLEAN_FEATURES", set())

        warnings = engine._validate_features({"age": -1})
        assert warnings == ["INVALID_NUMERIC_FEATURE:age"]

    def test_non_negative_feature_accepts_zero(self, monkeypatch):
        monkeypatch.setattr(
            engine, "NON_NEGATIVE_NUMERIC_FEATURES", {"age"}
        )
        monkeypatch.setattr(engine, "SIGNED_NUMERIC_FEATURES", set())
        monkeypatch.setattr(engine, "BOOLEAN_FEATURES", set())

        assert engine._validate_features({"age": 0}) == []

    def test_signed_feature_accepts_negative_value(self, monkeypatch):
        monkeypatch.setattr(engine, "BOOLEAN_FEATURES", set())
        monkeypatch.setattr(engine, "NON_NEGATIVE_NUMERIC_FEATURES", set())
        monkeypatch.setattr(engine, "SIGNED_NUMERIC_FEATURES", {"delta"})

        assert engine._validate_features({"delta": -5}) == []

    def test_signed_feature_rejects_non_finite_value(self, monkeypatch):
        monkeypatch.setattr(engine, "BOOLEAN_FEATURES", set())
        monkeypatch.setattr(engine, "NON_NEGATIVE_NUMERIC_FEATURES", set())
        monkeypatch.setattr(engine, "SIGNED_NUMERIC_FEATURES", {"delta"})

        warnings = engine._validate_features({"delta": float("nan")})
        assert warnings == ["INVALID_NUMERIC_FEATURE:delta"]


class TestSummaryExtended:

    def test_summary_without_findings(self):
        summary = engine._create_summary("low", [], "high")
        assert "belirgin bir risk bulgusu" in summary

    def test_summary_with_findings(self):
        items = [
            finding(title="DNS risk"),
            finding(title="SSL risk"),
        ]
        summary = engine._create_summary("high", items, "high")

        assert "2 bulgu" in summary
        assert "DNS risk" in summary
        assert "SSL risk" in summary

    def test_low_confidence_summary(self):
        summary = engine._create_summary("low", [], "low")
        assert "analiz güveni düşüktür" in summary

    def test_medium_confidence_summary(self):
        summary = engine._create_summary("medium", [], "medium")
        assert "analiz güvenini düşürmektedir" in summary


class TestRemainingEngineBranches:

    def test_invalid_boolean_feature_is_removed_before_rule_evaluation(
        self, monkeypatch
    ):
        monkeypatch.setattr(engine, "BOOLEAN_FEATURES", {"enabled"})
        monkeypatch.setattr(engine, "NON_NEGATIVE_NUMERIC_FEATURES", set())
        monkeypatch.setattr(engine, "SIGNED_NUMERIC_FEATURES", set())

        captured = {}

        def fake_evaluate(features):
            captured.update(features)
            return []

        monkeypatch.setattr(engine, "evaluate_domain_rules", fake_evaluate)

        engine.analyze_domain_features({"features": {"enabled": 1}})
        assert "enabled" not in captured

    def test_negative_non_negative_feature_is_removed(self, monkeypatch):
        monkeypatch.setattr(engine, "BOOLEAN_FEATURES", set())
        monkeypatch.setattr(
            engine, "NON_NEGATIVE_NUMERIC_FEATURES", {"age"}
        )
        monkeypatch.setattr(engine, "SIGNED_NUMERIC_FEATURES", set())

        captured = {}

        def fake_evaluate(features):
            captured.update(features)
            return []

        monkeypatch.setattr(engine, "evaluate_domain_rules", fake_evaluate)

        engine.analyze_domain_features({"features": {"age": -1}})
        assert "age" not in captured

    def test_non_finite_signed_feature_is_removed(self, monkeypatch):
        monkeypatch.setattr(engine, "BOOLEAN_FEATURES", set())
        monkeypatch.setattr(engine, "NON_NEGATIVE_NUMERIC_FEATURES", set())
        monkeypatch.setattr(engine, "SIGNED_NUMERIC_FEATURES", {"delta"})

        captured = {}

        def fake_evaluate(features):
            captured.update(features)
            return []

        monkeypatch.setattr(engine, "evaluate_domain_rules", fake_evaluate)

        engine.analyze_domain_features({
            "features": {"delta": float("nan")}
        })
        assert "delta" not in captured

    def test_medium_confidence_with_more_than_two_issues_is_low(self):
        coverage = {
            "score": engine.CONFIDENCE_THRESHOLDS["medium"],
            "known_weight": 1.0,
            "unknown": [],
        }

        result = engine._get_analysis_confidence(
            coverage,
            ["issue-1", "issue-2", "issue-3"],
        )
        assert result == "low"

    def test_medium_confidence_with_two_issues(self):
        coverage = {
            "score": engine.CONFIDENCE_THRESHOLDS["medium"],
            "known_weight": 1.0,
            "unknown": [],
        }

        result = engine._get_analysis_confidence(
            coverage,
            ["issue-1", "issue-2"],
        )
        assert result == "medium"
