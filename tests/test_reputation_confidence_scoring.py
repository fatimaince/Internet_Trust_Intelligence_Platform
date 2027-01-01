"""Reputation güvenilirlik hesabının bileşen, tavan ve veri kalitesi sözleşmesi."""

from math import fsum, inf, nan

import pytest
import requests
from pydantic import ValidationError

from common.envelope import CollectionEnvelope
from modules.reputation.evidence.builder import build_evidence_context
from modules.reputation.providers import BaseProvider, ProviderResult
from modules.reputation.scoring.config import ConfidenceWeights, RiskWeights, ScoringConfig
from modules.reputation.scoring.context import build_scoring_context
from modules.reputation.scoring.models import ConfidenceScore


# URLhaus kararı çevrimiçi URL kaydı ister. Burada yalnızca karar sayıları ölçülür.
PROVIDERS = ("virustotal", "independent_feed", "openphish", "alienvault_otx")
THREE = PROVIDERS[:3]
H, M, S, U = "harmless", "malicious", "suspicious", "unknown"
WEIGHTS = {
    "provider_coverage": 30, "verdict_coverage": 25, "verdict_consistency": 20,
    "evidence_provenance": 15, "provider_diversity": 10,
}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Confidence hesabı provider veya HTTP çağrısı yapamaz")

    for provider in BaseProvider.__subclasses__():
        monkeypatch.setattr(provider, "lookup", forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setattr(requests.Session, "send", forbidden)


def context_for(verdicts=(H, H, H), *, expected=THREE, status="success",
                provenance="complete", sources=None, indicator=False, reverse=False):
    results = [ProviderResult(name, verdict) for name, verdict in zip(PROVIDERS, verdicts)]
    if indicator:
        results[0].phishing_indicators = ["example.test"]
    if reverse:
        results.reverse()
    raw = {
        "indicators": [r.indicator() for r in results],
        "phishing_indicators": ["example.test"] if indicator else [],
    }
    record = {
        "assessment_id": "a0000000-0000-4000-8000-000000000001",
        "collection_id": "c0000000-0000-4000-8000-000000000002",
        "collected_at": "2026-12-04T09:15:00Z",
        "module": "reputation", "target": "example.test", "collection_status": status,
        "raw_data": raw,
    }
    if sources is None:
        record["sources"] = [r.provider for r in results]
    elif sources != "legacy":
        record["sources"] = list(sources)

    evidence = None
    if provenance is not None:
        if provenance == "partial":
            # Ham kayıttaki referansın kanıt tarafında karşılığı yok.
            raw["indicators"][0]["reference"] = "https://report.test/A"
        evidence = build_evidence_context(
            CollectionEnvelope.model_validate(record),
            [] if provenance == "unavailable" else results,
        )
        assert evidence.provenance_status == provenance
    return build_scoring_context(record, evidence_context=evidence, expected_providers=expected)


def confidence(context, **kwargs):
    from modules.reputation.scoring.confidence import calculate_confidence

    result = calculate_confidence(context, **kwargs)
    assert isinstance(result, ConfidenceScore)
    assert 0 <= result.score <= 100
    assert result.overlap_adjustment >= 0
    assert isinstance(result.components, tuple)
    assert len(result.components) == len(WEIGHTS)
    assert {c.name for c in result.components} == set(WEIGHTS)
    for component in result.components:
        assert component.reason.strip()
        if component.value is None:
            assert component.effective_weight == component.points == 0
        else:
            assert component.points == pytest.approx(
                component.value * component.effective_weight, abs=1e-10
            )
    total = fsum(c.points for c in result.components) + result.overlap_adjustment
    assert result.uncapped_score == pytest.approx(total, abs=1e-10)
    assert result.score <= round(total, 2)
    if result.score < round(total, 2):
        assert result.caps_applied and all(reason.strip() for reason in result.caps_applied)
    return result


def parts(result):
    return {component.name: component for component in result.components}


def test_full_confidence_explains_all_five_default_components():
    result = confidence(context_for())
    assert result.score == result.uncapped_score == 100
    assert result.overlap_adjustment == 0
    assert result.caps_applied == ()
    for name, component in parts(result).items():
        assert component.value == 1
        assert component.weight == component.effective_weight == component.points == WEIGHTS[name]


@pytest.mark.parametrize("verdicts, expected", [
    ((M, M, M), 1), ((H, H, H), 1), ((M, M, H), 1 / 3), ((M, H, H), 1 / 3),
    ((M, H, S), 0), ((M, H, U), 0), ((M, S, S), None), ((S, S, S), None),
])
def test_consistency_uses_only_malicious_and_harmless(verdicts, expected):
    result = confidence(context_for(verdicts))
    components = parts(result)
    assert components["verdict_coverage"].value == pytest.approx(
        (3 - verdicts.count(U)) / 3
    )
    consistency = components["verdict_consistency"]
    if expected is None:
        assert consistency.value is None
        assert fsum(c.effective_weight for c in result.components) == pytest.approx(100)
    else:
        assert consistency.value == pytest.approx(expected)
        assert consistency.points == pytest.approx(20 * expected)


@pytest.mark.parametrize("verdicts, raw, final", [
    ((M, M, H), 260 / 3, 86.67),
    ((H, H, U), 260 / 3, 86.67),
    ((M, H, S), 75, 75),
    ((M, H, U), 200 / 3, 66.67),
])
def test_only_final_confidence_is_rounded(verdicts, raw, final):
    result = confidence(context_for(verdicts))
    assert result.uncapped_score == pytest.approx(raw, abs=1e-10)
    assert result.score == final


def test_returned_sources_and_known_verdicts_have_separate_denominators():
    result = confidence(context_for(
        (H, H), sources=[" VirusTotal ", "virustotal", "INDEPENDENT_FEED", "openphish"],
        provenance=None,
    ))
    components = parts(result)
    assert components["provider_coverage"].value == 1
    assert components["verdict_coverage"].value == pytest.approx(2 / 3)
    assert components["provider_diversity"].value == 0.5
    assert result.overlap_adjustment == 0


def test_normalized_duplicates_never_make_known_count_exceed_returned_count():
    context = context_for((M, H), expected=["independent_feed", " VirusTotal ", "VIRUSTOTAL"],
                          sources=["independent_feed", " INDEPENDENT_FEED ", "virustotal"])
    components = parts(confidence(context))
    assert components["provider_coverage"].value == 1
    assert components["verdict_coverage"].value == 1
    assert components["provider_diversity"].value == 0.5


@pytest.mark.parametrize("sources", ["legacy", []])
def test_missing_legacy_sources_use_only_known_provider_names(sources):
    result = confidence(context_for((H, U), sources=sources, provenance=None))
    components = parts(result)
    assert components["provider_coverage"].value == pytest.approx(2 / 3)
    assert components["verdict_coverage"].value == 0.5
    assert components["provider_diversity"].value == 0
    assert components["verdict_consistency"].value is None
    assert result.overlap_adjustment == pytest.approx(6.25)


def test_unknown_expected_set_redistributes_weight_without_assuming_coverage():
    result = confidence(context_for(expected=None))
    components = parts(result)
    assert components["provider_coverage"].value is None
    assert components["verdict_coverage"].effective_weight == pytest.approx(2500 / 70)
    assert result.overlap_adjustment == 0
    assert result.uncapped_score == pytest.approx(100)
    assert result.score == 70


@pytest.mark.parametrize("count, diversity", [(1, 0), (2, 0.5), (3, 1), (4, 1)])
def test_diversity_saturates_and_only_applicable_providers_are_expected(count, diversity):
    result = confidence(context_for((H,) * count, expected=PROVIDERS[:count]))
    components = parts(result)
    assert components["provider_coverage"].value == 1
    assert components["provider_diversity"].value == diversity
    assert result.overlap_adjustment == 0
    if count == 1:
        assert components["verdict_consistency"].value is None
        assert result.uncapped_score == 87.5
        assert result.score == 60


@pytest.mark.parametrize("verdicts, diversity", [
    ((M, M, H), 1), ((M, H, S), 0.5), ((H, H, U), 0.5), ((H, U, U), 0), ((S, S, S), 0),
])
def test_diversity_counts_only_malicious_and_harmless_sources(verdicts, diversity):
    components = parts(confidence(context_for(verdicts)))
    assert components["provider_coverage"].value == 1
    assert components["provider_diversity"].value == diversity


def test_partial_collection_corrects_only_the_shared_loss_then_caps():
    result = confidence(context_for((H, H), status="partial"))
    components = parts(result)
    assert components["provider_coverage"].points == pytest.approx(20)
    assert components["provider_diversity"].points == 5
    assert components["verdict_coverage"].points == 25
    assert result.overlap_adjustment == 5
    assert result.uncapped_score == pytest.approx(90)
    assert result.score == 70


def test_overlap_is_limited_by_the_smaller_loss_with_custom_weights():
    weights = ConfidenceWeights(provider_coverage=3, provider_diversity=37)
    result = confidence(context_for((M, M), status="partial"),
                        config=ScoringConfig(confidence_weights=weights))
    assert result.overlap_adjustment == pytest.approx(1)
    assert result.uncapped_score == pytest.approx(81.5)
    assert result.score == 70


def test_overlap_uses_expected_diversity_and_effective_weights():
    # E=2, R=1. D(E)=0.5, D(R)=0 ve etkin çeşitlilik ağırlığı 12.5.
    result = confidence(context_for((H,), expected=THREE[:2], status="partial"))
    assert parts(result)["provider_diversity"].effective_weight == 12.5
    assert result.overlap_adjustment == 6.25
    assert result.uncapped_score == pytest.approx(75)
    assert result.score == 60



@pytest.mark.parametrize("provenance, value, raw, final", [
    ("partial", 0.5, 92.5, 85), ("unavailable", 0, 85, 75), (None, 0, 85, 75),
])
def test_evidence_value_and_ceiling_are_explained(provenance, value, raw, final):
    result = confidence(context_for(provenance=provenance))
    assert parts(result)["evidence_provenance"].value == value
    assert result.uncapped_score == raw
    assert result.score == final


def test_combined_ceilings_use_minimum_and_do_not_subtract_penalties():
    result = confidence(context_for((H,), expected=None, status="partial", provenance=None))
    # Yalnızca verdict coverage, provenance ve diversity uygulanabilir.
    assert result.overlap_adjustment == 0
    assert result.uncapped_score == 50
    assert result.score == 50


def test_lowest_of_multiple_binding_ceilings_wins():
    result = confidence(context_for((M,), expected=None, status="partial",
                                    provenance="partial"))
    # Etkin ağırlıklarla 50 + 15 + 0. Tek bilinen karar tavanı 60.
    assert result.uncapped_score == 65
    assert result.score == 60


@pytest.mark.parametrize("status", ["success", "failed"])
def test_no_results_never_generate_confidence_or_overlap(status):
    result = confidence(context_for((), status=status, provenance="unavailable"))
    assert parts(result)["verdict_coverage"].value is None
    assert result.overlap_adjustment == 0
    assert result.score == 0


@pytest.mark.parametrize("indicator, expected", [(False, 0), (True, 40)])
def test_unknown_verdicts_are_not_harmless_even_with_complete_provenance(indicator, expected):
    result = confidence(context_for((U, U, U), indicator=indicator))
    components = parts(result)
    assert components["verdict_coverage"].value == 0
    assert components["verdict_consistency"].value is None
    assert result.score == expected


def test_only_one_known_verdict_limits_confidence_despite_three_sources():
    result = confidence(context_for((S, U, U)))
    assert parts(result)["verdict_coverage"].value == pytest.approx(1 / 3)
    assert result.uncapped_score == pytest.approx(200 / 3)
    assert result.score == 60


def test_no_applicable_positive_weight_is_safe_and_does_not_invent_points():
    weights = ConfidenceWeights(
        provider_coverage=100, verdict_coverage=0, verdict_consistency=0,
        evidence_provenance=0, provider_diversity=0,
    )
    result = confidence(context_for(expected=None), config=ScoringConfig(confidence_weights=weights))
    assert all(c.effective_weight == 0 for c in result.components)
    assert result.score == result.uncapped_score == result.overlap_adjustment == 0


def test_risk_weights_order_and_repeated_calls_do_not_change_confidence():
    context = context_for((M, H, S))
    before = context.model_dump()
    config = ScoringConfig(risk_weights=RiskWeights(malicious_verdict=1, suspicious=100))
    first = confidence(context)
    assert first == confidence(context, config=config)
    assert first == confidence(context_for((M, H, S), reverse=True))
    assert first == confidence(context)
    assert context.model_dump() == before


def component(**overrides):
    from modules.reputation.scoring.models import ConfidenceComponent

    return ConfidenceComponent(**{
        "name": "provider_coverage", "value": 1.0, "weight": 30,
        "effective_weight": 30, "points": 30, "reason": "3/3",
        **overrides,
    })


@pytest.mark.parametrize("field, value", [
    ("name", "unknown_metric"), ("value", -0.1), ("value", 1.1), ("value", nan),
    ("value", True), ("weight", -1), ("effective_weight", inf), ("points", 101),
    ("points", "30"), ("reason", "   "), ("unexpected", True),
])
def test_component_rejects_invalid_data(field, value):
    with pytest.raises(ValidationError):
        component(**{field: value})


def test_duplicate_component_names_are_rejected():
    item = component()
    with pytest.raises(ValidationError):
        ConfidenceScore(score=60, components=(item, item), uncapped_score=60)


def test_legacy_score_defaults_and_explained_score_json_round_trip():
    legacy = ConfidenceScore(score=80)
    assert legacy.components == legacy.caps_applied == ()
    assert legacy.uncapped_score is None
    assert legacy.overlap_adjustment == 0
    original = confidence(context_for((M, M), status="partial"))
    restored = ConfidenceScore.model_validate_json(original.model_dump_json())
    assert restored == original
    assert isinstance(restored.caps_applied, tuple)
    with pytest.raises(ValidationError):
        restored.components[0].points = 0
