import math

import pytest

from modules.domain.analyzers.findings import Finding
from modules.domain.scoring import calculate_domain_risk


def make_finding(
    code="DNSSEC_DISABLED",
    score=10,
    severity="medium",
):
    return Finding(
        code=code,
        title=code,
        description=f"Test finding: {code}",
        severity=severity,
        score=score,
    )


# ---------------------------------------------------------
# BASIC SCORE TESTS
# ---------------------------------------------------------

def test_empty_findings_returns_zero():
    result = calculate_domain_risk([])

    assert result.score == 0.0
    assert result.level == "low"
    assert result.assessment_status == "assessed"


def test_single_finding_score():
    result = calculate_domain_risk([
        make_finding(score=25)
    ])

    assert result.score == 25.0
    assert result.level == "medium"


def test_zero_score_finding():
    result = calculate_domain_risk([
        make_finding(score=0)
    ])

    assert result.score == 0.0
    assert result.level == "low"


@pytest.mark.parametrize(
    ("score", "expected_level"),
    [
        (0, "low"),
        (24, "low"),
        (24.9, "low"),
        (25, "medium"),
        (49.9, "medium"),
        (50, "high"),
        (74.9, "high"),
        (75, "critical"),
        (100, "critical"),
    ],
)
def test_risk_level_thresholds(score, expected_level):
    finding = make_finding(score=int(score))
    finding.score = score

    result = calculate_domain_risk([finding])

    assert result.level == expected_level


def test_score_never_exceeds_100():
    result = calculate_domain_risk([
        make_finding("SSL_CERTIFICATE_EXPIRED", 100, "critical"),
        make_finding("DNSSEC_DISABLED", 50),
    ])

    assert result.score == 100.0


def test_score_is_never_negative():
    result = calculate_domain_risk([
        make_finding(score=0)
    ])

    assert result.score >= 0


# ---------------------------------------------------------
# RISK COMBINATION TESTS
# ---------------------------------------------------------

def test_independent_risks_use_diminishing_returns():
    result = calculate_domain_risk([
        make_finding("DNSSEC_DISABLED", 10),
        make_finding("DOMAIN_RECENTLY_REGISTERED", 25),
    ])

    # 100 * (1 - (1 - 0.10) * (1 - 0.25))
    assert result.score == 32.5


def test_three_independent_findings():
    result = calculate_domain_risk([
        make_finding("DNSSEC_DISABLED", 10),
        make_finding("DOMAIN_RECENTLY_REGISTERED", 25),
        make_finding("CUSTOM_RULE", 20),
    ])

    expected = 100 * (1 - 0.90 * 0.75 * 0.80)

    assert result.score == round(expected, 2)


def test_input_order_does_not_change_score():
    first = calculate_domain_risk([
        make_finding("DNSSEC_DISABLED", 10),
        make_finding("DOMAIN_RECENTLY_REGISTERED", 25),
    ])

    second = calculate_domain_risk([
        make_finding("DOMAIN_RECENTLY_REGISTERED", 25),
        make_finding("DNSSEC_DISABLED", 10),
    ])

    assert first.score == second.score
    assert first.level == second.level


def test_marginal_contributions_sum_to_total_score():
    result = calculate_domain_risk([
        make_finding("DNSSEC_DISABLED", 10),
        make_finding("DOMAIN_RECENTLY_REGISTERED", 25),
        make_finding("CUSTOM_RULE", 20),
    ])

    total_marginal = sum(
        item.marginal
        for item in result.contributions
        if item.counted
    )

    assert total_marginal == pytest.approx(result.score, abs=0.02)


# ---------------------------------------------------------
# DUPLICATE FINDING TESTS
# ---------------------------------------------------------

def test_duplicate_codes_are_counted_once():
    result = calculate_domain_risk([
        make_finding("DNSSEC_DISABLED", 10),
        make_finding("DNSSEC_DISABLED", 20),
    ])

    assert len(result.contributions) == 1
    assert result.score == 20.0


def test_highest_score_is_selected_for_duplicate_code():
    result = calculate_domain_risk([
        make_finding("DNSSEC_DISABLED", 10, "low"),
        make_finding("DNSSEC_DISABLED", 20, "high"),
    ])

    assert result.contributions[0].points == 20.0
    assert result.contributions[0].severity == "high"


# ---------------------------------------------------------
# CORRELATION TESTS
# ---------------------------------------------------------

def test_domain_age_correlation():
    result = calculate_domain_risk([
        make_finding("DOMAIN_RECENTLY_REGISTERED", 25, "high"),
        make_finding("DOMAIN_YOUNG", 15, "medium"),
    ])

    assert result.score == 25.0
    assert sum(x.counted for x in result.contributions) == 1


def test_domain_expiration_correlation():
    result = calculate_domain_risk([
        make_finding("DOMAIN_EXPIRED", 100, "critical"),
        make_finding("DOMAIN_EXPIRING_SOON", 30, "high"),
    ])

    assert result.score == 100.0
    assert sum(x.counted for x in result.contributions) == 1


def test_dns_nameserver_correlation():
    result = calculate_domain_risk([
        make_finding("DNS_NO_NAMESERVERS", 25, "high"),
        make_finding("DNS_SINGLE_NAMESERVER", 10, "medium"),
    ])

    assert result.score == 25.0
    assert sum(x.counted for x in result.contributions) == 1


def test_ssl_correlation():
    result = calculate_domain_risk([
        make_finding("SSL_CERTIFICATE_EXPIRED", 100, "critical"),
        make_finding("SSL_CERTIFICATE_INVALID", 60, "high"),
    ])

    assert result.score == 100.0
    assert sum(x.counted for x in result.contributions) == 1


def test_unrelated_findings_are_both_counted():
    result = calculate_domain_risk([
        make_finding("DNSSEC_DISABLED", 10),
        make_finding("DOMAIN_RECENTLY_REGISTERED", 25),
    ])

    assert sum(x.counted for x in result.contributions) == 2


def test_excluded_correlated_finding_has_explanation():
    result = calculate_domain_risk([
        make_finding("DOMAIN_RECENTLY_REGISTERED", 25),
        make_finding("DOMAIN_YOUNG", 15),
    ])

    excluded = [
        item for item in result.contributions
        if not item.counted
    ]

    assert len(excluded) == 1
    assert excluded[0].note
    assert excluded[0].marginal == 0.0


# ---------------------------------------------------------
# INVALID DATA TESTS
# ---------------------------------------------------------

@pytest.mark.parametrize(
    "invalid_score",
    [
        -1,
        float("nan"),
        float("inf"),
        float("-inf"),
        True,
        "10",
        None,
    ],
)
def test_invalid_scores_are_skipped(invalid_score):
    finding = make_finding()
    finding.score = invalid_score

    result = calculate_domain_risk([finding])

    assert result.score is None
    assert result.assessment_status == "not_assessable"


def test_invalid_score_with_valid_finding_marks_partial():
    invalid = make_finding("INVALID_RULE", 10)
    invalid.score = float("nan")

    result = calculate_domain_risk([
        invalid,
        make_finding("DNSSEC_DISABLED", 10),
    ])

    assert result.score == 10.0
    assert result.assessment_status == "partial"


def test_invalid_severity_is_skipped():
    finding = make_finding()
    finding.severity = "unknown"

    result = calculate_domain_risk([finding])

    assert result.score is None
    assert result.assessment_status == "not_assessable"


def test_non_finding_entry_is_skipped():
    result = calculate_domain_risk([
        "invalid",
        make_finding(score=10),
    ])

    assert result.score == 10.0
    assert result.assessment_status == "partial"


def test_invalid_collection_type_raises_error():
    with pytest.raises(TypeError):
        calculate_domain_risk("invalid")


def test_invalid_assessment_status_raises_error():
    with pytest.raises(ValueError):
        calculate_domain_risk(
            [],
            assessment_status="unknown",
        )


# ---------------------------------------------------------
# ASSESSMENT STATUS TESTS
# ---------------------------------------------------------

def test_not_assessable_returns_none():
    result = calculate_domain_risk(
        [],
        assessment_status="not_assessable",
    )

    assert result.score is None
    assert result.level == "not_assessed"
    assert result.assessment_status == "not_assessable"


def test_partial_status_is_preserved():
    result = calculate_domain_risk(
        [make_finding(score=10)],
        assessment_status="partial",
    )

    assert result.score == 10.0
    assert result.assessment_status == "partial"


def test_unknown_finding_code_is_supported():
    result = calculate_domain_risk([
        make_finding("CUSTOM_DOMAIN_RULE", 30)
    ])

    assert result.score == 30.0
    assert any(
        "Bilinmeyen bulgu kodu" in note
        for note in result.notes
    )


# ---------------------------------------------------------
# DETERMINISM AND OUTPUT TESTS
# ---------------------------------------------------------

def test_input_findings_are_not_modified():
    findings = [
        make_finding("DNSSEC_DISABLED", 10),
        make_finding("DOMAIN_RECENTLY_REGISTERED", 25),
    ]

    original_scores = [
        item.score for item in findings
    ]

    calculate_domain_risk(findings)

    assert [
        item.score for item in findings
    ] == original_scores


def test_result_is_deterministic():
    findings = [
        make_finding("DNSSEC_DISABLED", 10),
        make_finding("DOMAIN_RECENTLY_REGISTERED", 25),
    ]

    first = calculate_domain_risk(findings)
    second = calculate_domain_risk(findings)

    assert first.to_dict() == second.to_dict()


def test_generator_input_is_supported():
    findings = (
        make_finding(code, score)
        for code, score in [
            ("DNSSEC_DISABLED", 10),
            ("CUSTOM_RULE", 20),
        ]
    )

    result = calculate_domain_risk(findings)

    assert result.score == 28.0


def test_to_dict_contains_expected_fields():
    result = calculate_domain_risk([
        make_finding(score=10)
    ])

    data = result.to_dict()

    assert data["score"] == 10.0
    assert data["level"] == "low"
    assert data["assessment_status"] == "assessed"
    assert data["model_version"] == "2.0.0"
    assert "contributions" in data
    assert "notes" in data


def test_score_is_finite():
    result = calculate_domain_risk([
        make_finding("DNSSEC_DISABLED", 10),
        make_finding("CUSTOM_RULE", 20),
    ])

    assert math.isfinite(result.score)


# ---------------------------------------------------------
# ADDITIONAL BRANCH COVERAGE TESTS
# ---------------------------------------------------------

def test_duplicate_correlation_code_raises_error(monkeypatch):
    import modules.domain.scoring.engine as engine

    monkeypatch.setattr(
        engine,
        "CORRELATION_GROUPS",
        {
            "group_one": ("DUPLICATE_CODE",),
            "group_two": ("DUPLICATE_CODE",),
        },
    )

    with pytest.raises(ValueError, match="birden fazla"):
        engine._build_group_map()


def test_is_valid_score_handles_overflow():
    import modules.domain.scoring.engine as engine

    assert engine._is_valid_score(10**1000) is False


def test_non_iterable_findings_raise_type_error():
    with pytest.raises(TypeError, match="iterable"):
        calculate_domain_risk(123)


@pytest.mark.parametrize("invalid_code", [None, "", "   "])
def test_invalid_finding_codes_are_skipped(invalid_code):
    finding = make_finding()
    finding.code = invalid_code

    result = calculate_domain_risk([finding])

    assert result.score is None
    assert result.assessment_status == "not_assessable"
    assert any(
        "Geçersiz bulgu kodu" in note
        for note in result.notes
    )


def test_duplicate_with_equal_score_keeps_previous_finding():
    first = make_finding("CUSTOM_DUPLICATE", 20, "medium")
    second = make_finding("CUSTOM_DUPLICATE", 20, "medium")

    result = calculate_domain_risk([first, second])

    assert len(result.contributions) == 1
    assert result.contributions[0].points == 20.0
    assert result.contributions[0].severity == "medium"
    assert any(
        "Tekrarlanan bulgu kodu" in note
        for note in result.notes
    )


# ---------------------------------------------------------
# HIGH RISK DOMAIN SCENARIO
# ---------------------------------------------------------

def test_multiple_serious_findings_produce_critical_risk():
    result = calculate_domain_risk([
        make_finding(
            "SSL_CERTIFICATE_EXPIRED",
            100,
            "critical",
        ),
        make_finding(
            "DOMAIN_RECENTLY_REGISTERED",
            25,
            "high",
        ),
        make_finding(
            "DNSSEC_DISABLED",
            20,
            "medium",
        ),
        make_finding(
            "DNS_NO_NAMESERVERS",
            25,
            "high",
        ),
    ])

    assert result.score >= 75
    assert result.level == "critical"
    assert result.assessment_status == "assessed"
