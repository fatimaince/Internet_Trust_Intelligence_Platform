
import pytest

from modules.domain.analyzers import engine
from modules.domain.analyzers.findings import Finding


def make_finding(
    code="DOMAIN_RECENTLY_REGISTERED",
    severity="medium",
    score=25,
):
    return Finding(
        code=code,
        title="Recently registered domain",
        description="The domain was registered recently.",
        severity=severity,
        score=score,
        evidence={"domain_age_days": 10},
        recommendation="Review the domain carefully.",
    )


def test_analyzer_uses_domain_scoring_engine(monkeypatch):
    finding = make_finding()

    monkeypatch.setattr(
        engine,
        "evaluate_domain_rules",
        lambda features: [finding],
    )

    result = engine.analyze_domain_features({})

    assert result["risk_score"] == 25.0
    assert result["risk_level"] == "medium"
    assert result["risk_assessment_status"] == "assessed"
    assert result["risk_model_version"] == "2.0.0"


def test_analyzer_returns_risk_contributions(monkeypatch):
    finding = make_finding()

    monkeypatch.setattr(
        engine,
        "evaluate_domain_rules",
        lambda features: [finding],
    )

    result = engine.analyze_domain_features({})

    assert len(result["risk_contributions"]) == 1

    contribution = result["risk_contributions"][0]

    assert contribution["code"] == finding.code
    assert contribution["severity"] == finding.severity
    assert contribution["points"] == finding.score
    assert contribution["counted"] is True
    assert "marginal" in contribution
    assert "group" in contribution
    assert "note" in contribution


def test_analyzer_returns_risk_notes(monkeypatch):
    monkeypatch.setattr(
        engine,
        "evaluate_domain_rules",
        lambda features: [],
    )

    result = engine.analyze_domain_features({})

    assert isinstance(result["risk_notes"], list)


def test_analyzer_handles_empty_findings(monkeypatch):
    monkeypatch.setattr(
        engine,
        "evaluate_domain_rules",
        lambda features: [],
    )

    result = engine.analyze_domain_features({})

    assert result["risk_score"] == 0.0
    assert result["risk_level"] == "low"
    assert result["risk_assessment_status"] == "assessed"
    assert result["risk_contributions"] == []
    assert result["findings"] == []


def test_analyzer_preserves_existing_result_fields(monkeypatch):
    monkeypatch.setattr(
        engine,
        "evaluate_domain_rules",
        lambda features: [],
    )

    result = engine.analyze_domain_features({})

    expected_fields = {
        "risk_score",
        "risk_level",
        "analysis_confidence",
        "summary",
        "findings",
        "score_breakdown",
        "source_coverage",
        "feature_version",
        "analyzer_version",
        "data_quality_issues",
        "validation_warnings",
        "evidence",
    }

    assert expected_fields.issubset(result.keys())


def test_analyzer_supports_nested_features(monkeypatch):
    finding = make_finding()

    captured_features = {}

    def fake_evaluate(features):
        captured_features.update(features)
        return [finding]

    monkeypatch.setattr(
        engine,
        "evaluate_domain_rules",
        fake_evaluate,
    )

    result = engine.analyze_domain_features(
        {
            "features": {
                "domain_age_days": 10,
            },
            "evidence": {
                "domain_age": "test evidence",
            },
        }
    )

    assert captured_features["domain_age_days"] == 10
    assert result["evidence"] == {
        "domain_age": "test evidence"
    }


def test_analyzer_rejects_non_mapping_input():
    with pytest.raises(TypeError):
        engine.analyze_domain_features(None)


def test_analyzer_returns_data_quality_issues(monkeypatch):
    monkeypatch.setattr(
        engine,
        "evaluate_domain_rules",
        lambda features: [],
    )

    result = engine.analyze_domain_features(
        {
            "data_quality_issues": [
                "DNS_TIMEOUT",
                "DNS_TIMEOUT",
                "SSL_UNAVAILABLE",
            ]
        }
    )

    assert result["data_quality_issues"] == [
        "DNS_TIMEOUT",
        "SSL_UNAVAILABLE",
    ]
