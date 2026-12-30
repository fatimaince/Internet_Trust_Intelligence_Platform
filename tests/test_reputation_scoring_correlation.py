"""Tekil olay ilişkileri ve açıklanabilir risk katkıları."""

from math import inf, nan
from uuid import UUID

import pytest
import requests
from pydantic import ValidationError

from common.envelope import CollectionEnvelope
from modules.reputation.analyzers.engine import analyze_reputation
from modules.reputation.evidence.builder import build_evidence_context
from modules.reputation.providers import BaseProvider, ProviderResult
from modules.reputation.scoring.config import RiskWeights, ScoringConfig
from modules.reputation.scoring.context import build_scoring_context


URL = "https://example.test/Pay?Key=Ab"
OTHER = "https://example.test/download"
PHISH = "REP_PHISHING_DETECTED"
MALWARE = "REP_MALWARE_DETECTED"
BLACKLIST = "REP_BLACKLIST_MATCH"
MALICIOUS = "REP_MALICIOUS_VERDICT"
MULTIPLE = "REP_MULTIPLE_MALICIOUS"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Korelasyon provider veya HTTP çağrısı yapamaz")

    for provider in BaseProvider.__subclasses__():
        monkeypatch.setattr(provider, "lookup", forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setattr(requests.Session, "send", forbidden)


def case(*results, evidence=True, extra_phishing=()):
    """Toplu Analyzer bulgularını gerçek Builder'ın tekil gözlemleriyle eşleştir."""
    raw = {"indicators": [item.indicator() for item in results]}
    for field in ("blacklist_matches", "phishing_indicators", "malware_indicators"):
        raw[field] = list(dict.fromkeys(
            value for item in results for value in getattr(item, field)
        ))
    raw["phishing_indicators"].extend(extra_phishing)
    envelope = CollectionEnvelope(
        assessment_id="a0000000-0000-4000-8000-000000000001",
        collection_id="c0000000-0000-4000-8000-000000000002",
        collected_at="2026-12-04T09:15:00Z",
        module="reputation", target=URL, collection_status="success",
        sources=[item.provider for item in results], raw_data=raw,
    )
    record = envelope.model_dump()
    proof = build_evidence_context(envelope, results) if evidence else None
    return analyze_reputation(record), build_scoring_context(record, evidence_context=proof)


def correlate(analysis, context, **options):
    from modules.reputation.scoring.correlation import correlate_findings

    return correlate_findings(analysis, context, **options)


def included(rows):
    return sorted((row.code, row.points) for row in rows if row.included)


def contribution(**changes):
    from modules.reputation.scoring.models import RiskContribution

    return RiskContribution(**{
        "code": PHISH, "group": "event-1", "points": 60,
        "included": False, "reason": "Aynı URL için daha yüksek katkı var.",
        **changes,
    })


def test_excluded_points_survive_frozen_model_and_score_round_trip():
    from modules.reputation.scoring.models import RiskScore

    excluded = contribution()
    winner = contribution(code=MALWARE, points=65, included=True, reason="En yüksek puan")
    assert excluded.points == 60 and excluded.included is False
    assert RiskScore(score=None).contributions == ()
    score = RiskScore(score=65, contributions=(winner, excluded))
    restored = RiskScore.model_validate_json(score.model_dump_json())
    assert restored == score
    assert restored.contributions == (winner, excluded)
    with pytest.raises(ValidationError):
        restored.contributions[1].included = True


@pytest.mark.parametrize("field, value", [
    ("code", " "), ("group", ""), ("reason", " \t"), ("included", 1),
    ("points", -1), ("points", 101), ("points", nan), ("points", inf),
    ("points", -inf), ("points", True), ("points", "60"), ("extra", 1),
])
def test_invalid_contribution_is_rejected(field, value):
    with pytest.raises(ValidationError):
        contribution(**{field: value})


def test_one_event_keeps_only_highest_configured_candidate():
    analysis, context = case(ProviderResult(
        "openphish", "malicious", phishing_indicators=[URL],
        blacklist_matches=["openphish"],
    ))
    cfg = ScoringConfig(risk_weights=RiskWeights(blacklist=90))
    rows = correlate(analysis, context, config=cfg)
    from modules.reputation.scoring.models import RiskContribution

    assert isinstance(rows, tuple)
    assert all(isinstance(row, RiskContribution) for row in rows)
    assert sorted((row.code, row.points) for row in rows) == sorted([
        (MALICIOUS, 65), (PHISH, 60), (BLACKLIST, 90),
    ])
    assert included(rows) == [(BLACKLIST, 90)]
    assert len({row.group for row in rows}) == 1
    assert all(row.reason.strip() and row.group.strip() for row in rows)


def test_duplicate_finding_has_only_one_included_contribution():
    analysis, context = case(ProviderResult("virustotal", "malicious"))
    analysis.findings.append(analysis.findings[0].model_copy(deep=True))
    assert included(correlate(analysis, context)) == [(MALICIOUS, 65)]


def test_single_and_multiple_verdicts_do_not_stack():
    analysis, context = case(
        ProviderResult("virustotal", "malicious"),
        ProviderResult("openphish", "malicious"),
    )
    single, _ = case(ProviderResult("virustotal", "malicious"))
    analysis.findings.extend(single.findings)
    rows = correlate(analysis, context)
    assert included(rows) == [(MULTIPLE, 85)]
    assert any(r.code == MALICIOUS and not r.included and r.points == 65 for r in rows)


def test_provider_names_alone_do_not_prove_independence():
    pair = case(ProviderResult("virustotal", "malicious"),
                ProviderResult("urlhaus", "suspicious"))
    assert included(correlate(*pair)) == [(MALICIOUS, 65)]


def test_shared_url_across_types_and_categories_forms_one_component():
    # OpenPhish URL → VirusTotal target → URLhaus URL. Üç kaynak, aynı olay.
    analysis, context = case(
        ProviderResult("openphish", "unknown", phishing_indicators=[URL]),
        ProviderResult("virustotal", "unknown", phishing_indicators=[URL],
                       malware_indicators=[URL]),
        ProviderResult("urlhaus", "unknown", malware_indicators=[URL]),
    )
    rows = correlate(analysis, context)
    candidates = [r for r in rows if r.code in (PHISH, MALWARE)]
    assert {r.code for r in candidates} == {PHISH, MALWARE}
    assert len({r.group for r in candidates}) == 1
    assert included(rows) == [(MALWARE, 65)]


@pytest.mark.parametrize("other", [
    "https://example.test/pay?Key=Ab",
    "https://example.test/Pay?Key=ab",
    "https://example.test/Pay?key=Ab",
])
def test_url_path_and_query_are_case_sensitive(other):
    pair = case(
        ProviderResult("virustotal", "unknown", phishing_indicators=[URL]),
        ProviderResult("urlhaus", "unknown", malware_indicators=[other]),
    )
    rows = correlate(*pair)
    assert included(rows) == sorted([(PHISH, 60), (MALWARE, 65)])
    assert len({r.group for r in rows if r.included}) == 2


def test_same_provider_and_same_text_do_not_merge_pulse_and_family():
    pair = case(ProviderResult(
        "alienvault_otx", "unknown", phishing_indicators=["Delta"],
        malware_indicators=["Delta"],
    ))
    rows = correlate(*pair)
    assert included(rows) == sorted([(PHISH, 60), (MALWARE, 65)])
    assert len({r.group for r in rows if r.included}) == 2


def test_aggregate_finding_cannot_bridge_two_distinct_events():
    # A'nın malware eşleşmesi B'nin phishing katkısını bastırmamalı.
    analysis, context = case(
        ProviderResult("openphish", "unknown", phishing_indicators=[URL, OTHER]),
        ProviderResult("urlhaus", "unknown", malware_indicators=[URL]),
    )
    assert sum(f.code == PHISH for f in analysis.findings) == 1
    rows = correlate(analysis, context)
    assert included(rows) == sorted([(MALWARE, 65), (PHISH, 60)])
    assert len({r.group for r in rows if r.included}) == 2



def test_verified_chain_and_equal_weights_have_a_stable_winner():
    # Karar ve liste tek OpenPhish eşleşmesine, malware aynı URL'ye bağlı.
    pair = case(
        ProviderResult("openphish", "malicious", phishing_indicators=[URL],
                       blacklist_matches=["openphish"]),
        ProviderResult("urlhaus", "unknown", malware_indicators=[URL]),
    )
    rows = correlate(*pair)
    assert {r.code for r in rows} == {BLACKLIST, MALICIOUS, PHISH, MALWARE}
    assert len({r.group for r in rows}) == 1
    assert included(rows) == [(min(MALICIOUS, MALWARE), 65)]


def test_no_evidence_keeps_only_the_max_without_inventing_a_source():
    analysis, context = case(
        ProviderResult("openphish", "unknown", phishing_indicators=[URL]),
        ProviderResult("urlhaus", "unknown", malware_indicators=[OTHER]),
        evidence=False,
    )
    assert context.evidence_context is None
    rows = correlate(analysis, context)
    assert included(rows) == [(MALWARE, 65)]
    assert any(r.code == PHISH and not r.included and r.reason.strip() for r in rows)
    assert all(not f.providers for f in analysis.findings if f.code in (PHISH, MALWARE))


def test_partial_evidence_preserves_two_proven_events_without_a_third_vote():
    analysis, context = case(
        ProviderResult("openphish", "unknown", phishing_indicators=[URL]),
        ProviderResult("urlhaus", "unknown", malware_indicators=[OTHER]),
        extra_phishing=["https://unattributed.test/"],
    )
    assert context.evidence_context.provenance_status == "partial"
    rows = correlate(analysis, context)
    assert included(rows) == sorted([(PHISH, 60), (MALWARE, 65)])
    assert len({r.group for r in rows if r.included}) == 2


def test_deterministic_groups_ignore_input_order_and_preserve_inputs():
    feed = ProviderResult("openphish", "unknown", phishing_indicators=[URL, OTHER])
    second = ProviderResult("urlhaus", "unknown", malware_indicators=[URL])
    analysis, context = case(feed, second)
    reversed_analysis, reversed_context = case(
        second, ProviderResult("openphish", "unknown", phishing_indicators=[OTHER, URL]),
    )
    reversed_analysis.findings.reverse()
    before = analysis.model_dump(), context.model_dump()
    rows = correlate(analysis, context)
    assert rows == correlate(analysis, context)
    assert rows == correlate(reversed_analysis, reversed_context)
    assert before == (analysis.model_dump(), context.model_dump())


@pytest.mark.parametrize("field, value", [
    ("assessment_id", UUID(int=1)), ("collection_id", UUID(int=2)),
    ("entity", URL.lower()), ("collection_status", "partial"),
])
def test_correlation_rejects_unrelated_analysis(field, value):
    analysis, context = case(ProviderResult("virustotal", "malicious"))
    if field == "entity":
        for finding in analysis.findings:
            finding.entity = value
    setattr(analysis, field, value)
    with pytest.raises(ValueError):
        correlate(analysis, context)


def test_confirmed_contradiction_is_not_missing_evidence():
    analysis, _ = case(ProviderResult("virustotal", "malicious"))
    _, context = case(ProviderResult("virustotal", "harmless"))
    assert context.evidence_context.provenance_status == "complete"
    with pytest.raises(ValueError):
        correlate(analysis, context)


def test_urlhaus_without_observed_url_has_one_blacklist_candidate():
    item = ProviderResult("urlhaus", "unknown", blacklist_matches=["urlhaus", "a", "b"])
    analysis, context = case(item)
    assert not context.malware_indicators
    rows = correlate(analysis, context)
    assert included(rows) == [(BLACKLIST, 30)]
    assert sum(row.code == BLACKLIST for row in rows) == 1


def test_urlhaus_label_order_and_repeats_do_not_split_one_event():
    def rows(labels):
        item = ProviderResult("urlhaus", "malicious", blacklist_matches=labels)
        return correlate(*case(item))

    original = rows(["urlhaus", "a", "b"])
    assert original == rows(["b", " A ", "urlhaus", "a", "b"])
    assert {r.code for r in original} == {MALICIOUS, BLACKLIST}
    assert len({r.group for r in original}) == 1
    assert included(original) == [(MALICIOUS, 65)]
    assert any(r.code == BLACKLIST and r.points == 30 and not r.included for r in original)


@pytest.mark.parametrize("provenance", ["legacy", "partial", "complete"])
def test_missing_support_cannot_erase_a_verified_finding_in_any_order(provenance):
    from modules.reputation.scoring.risk import calculate_risk

    partial = provenance == "partial"
    # Kısmi kanıtta aynı hedefin malware bulgusu da 65 puanlık adaydır.
    # Bu yüzden yalnızca nihai skorun eşit olması yeterli değildir.
    analysis, context = case(
        ProviderResult("virustotal", "malicious", malware_indicators=[URL] if partial else []),
        ProviderResult("urlhaus", "unknown"),
        evidence=provenance != "legacy", extra_phishing=[OTHER] if partial else [],
    )
    if partial:
        assert context.evidence_context.provenance_status == "partial"
    elif provenance == "complete":
        assert context.evidence_context.provenance_status == "complete"
        assert context.provider_verdicts["urlhaus"] == "unknown"
    valid = next(f for f in analysis.findings if f.code == MALICIOUS)
    missing = valid.model_copy(update={"providers": ["urlhaus"]})
    others = [f for f in analysis.findings if f.code != MALICIOUS]
    expected = calculate_risk(analysis, context)
    assert expected.score == 65
    assert included(expected.contributions) == [(MALICIOUS, 65)]

    for order in ([missing, valid], [valid, missing], [valid, missing, valid]):
        variant = analysis.model_copy(update={"findings": [*order, *others]})
        result = calculate_risk(variant, context)
        assert result.score == expected.score
        assert result.contributions == expected.contributions
        assert correlate(variant, context) == expected.contributions


def test_distinct_valid_provider_support_is_combined_without_a_second_vote():
    analysis, context = case(
        ProviderResult("virustotal", "suspicious"),
        ProviderResult("urlhaus", "suspicious", malware_indicators=[URL]),
    )
    code = "REP_SUSPICIOUS_VERDICT"
    combined = next(f for f in analysis.findings if f.code == code)
    split = [combined.model_copy(update={"providers": [p]}) for p in combined.providers]
    assert len(split) == 2
    other = [f for f in analysis.findings if f.code != code]
    expected = correlate(analysis, context)
    assert included(expected) == [(MALWARE, 65)]
    for order in (split, split[::-1]):
        variant = analysis.model_copy(update={"findings": [*order, *other]})
        assert correlate(variant, context) == expected


@pytest.mark.parametrize("reverse", [False, True])
def test_verified_contradiction_is_rejected_in_both_orders(reverse):
    analysis, context = case(
        ProviderResult("virustotal", "malicious"),
        ProviderResult("urlhaus", "harmless"),
        evidence=False,
    )
    valid = next(f for f in analysis.findings if f.code == MALICIOUS)
    conflict = valid.model_copy(update={"providers": ["urlhaus"]})
    pair = [conflict, valid] if reverse else [valid, conflict]
    with pytest.raises(ValueError):
        correlate(analysis.model_copy(update={"findings": pair}), context)
