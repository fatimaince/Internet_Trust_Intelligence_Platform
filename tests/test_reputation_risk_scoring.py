"""Reputation risk puanı, veri yeterliliği ve açıklanabilirlik sözleşmesi."""

from uuid import UUID

import pytest
import requests

from common.envelope import CollectionEnvelope
from modules.reputation.analyzers.engine import analyze_reputation
from modules.reputation.analyzers.findings import ReputationFinding
from modules.reputation.evidence.builder import build_evidence_context
from modules.reputation.providers import BaseProvider, ProviderResult
from modules.reputation.scoring.config import ConfidenceWeights, RiskWeights, ScoringConfig
from modules.reputation.scoring.context import build_scoring_context
from modules.reputation.scoring.models import RiskContribution, RiskScore


TARGET = "example.test"
PHISH_URL = "https://example.test/Login"
IP = "8.8.8.8"
PHISH = "REP_PHISHING_DETECTED"
MALWARE = "REP_MALWARE_DETECTED"
MALICIOUS = "REP_MALICIOUS_VERDICT"
BLACKLIST = "REP_BLACKLIST_MATCH"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Risk hesabı provider veya HTTP çağrısı yapamaz")

    for provider in BaseProvider.__subclasses__():
        monkeypatch.setattr(provider, "lookup", forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setattr(requests.Session, "send", forbidden)


def inputs(*results, status="success", evidence=None, target=TARGET):
    raw = {
        "indicators": [item.indicator() for item in results],
        "blacklist_matches": [v for item in results for v in item.blacklist_matches],
        "phishing_indicators": [v for item in results for v in item.phishing_indicators],
        "malware_indicators": [v for item in results for v in item.malware_indicators],
    }
    envelope = CollectionEnvelope(
        assessment_id="a0000000-0000-4000-8000-000000000001",
        collection_id="c0000000-0000-4000-8000-000000000002",
        module="reputation", target=target, collected_at="2026-12-04T09:15:00Z",
        collection_status=status, sources=[r.provider for r in results], raw_data=raw,
    )
    proof = None
    if evidence is not None:
        proof = build_evidence_context(envelope, evidence)
    record = envelope.model_dump()
    return (analyze_reputation(record, evidence_context=proof),
            build_scoring_context(record, evidence_context=proof))


def risk(analysis, context, **options):
    from modules.reputation.scoring.risk import calculate_risk

    result = calculate_risk(analysis, context, **options)
    assert isinstance(result, RiskScore)
    return result


def independent_events():
    """Aynı IP için iki kaynağın birbirinden ayrı doğrudan kanıtı."""
    return (
        ProviderResult("virustotal", "unknown", malware_indicators=[IP]),
        ProviderResult("abuseipdb", "unknown", blacklist_matches=["abuseipdb"]),
    )


def urlhaus(verdict, *urls, labels=("urlhaus", "a", "b")):
    return ProviderResult("urlhaus", verdict, blacklist_matches=list(labels),
                          malware_indicators=list(urls),
                          url_metadata={url: ("online", None) for url in urls})


def additional_finding(code, *, anomaly=False):
    return ReputationFinding(
        code=code, entity=TARGET, category="anomaly" if anomaly else "indicator",
        severity="high", title="Ek bulgu", rationale="Test gözlemi",
        is_anomaly=anomaly,
    )


@pytest.mark.parametrize("code, field, target, results", [
    ("REP_MULTIPLE_MALICIOUS", "multiple_malicious", TARGET, (
        ProviderResult("virustotal", "malicious"),
        ProviderResult("independent_feed", "malicious"),
    )),
    (MALICIOUS, "malicious_verdict", TARGET, (ProviderResult("virustotal", "malicious"),)),
    ("REP_SUSPICIOUS_VERDICT", "suspicious", TARGET,
     (ProviderResult("independent_feed", "suspicious"),)),
    (PHISH, "phishing", PHISH_URL, (ProviderResult("openphish", "unknown",
                                                  phishing_indicators=[PHISH_URL]),)),
    (MALWARE, "malware", TARGET, (ProviderResult("virustotal", "unknown",
                                                malware_indicators=[TARGET]),)),
    (BLACKLIST, "blacklist", IP, (ProviderResult("abuseipdb", "unknown",
                                                blacklist_matches=["abuseipdb"]),)),
])
def test_each_risk_code_uses_its_configured_weight_even_without_evidence(
    code, field, target, results,
):
    pair = inputs(*results, target=target)
    assert risk(*pair).score == getattr(RiskWeights(), field)
    config = ScoringConfig(risk_weights=RiskWeights(**{field: 17.25}))
    result = risk(*pair, config=config)
    assert result.score == 17.25
    assert [(r.code, r.points) for r in result.contributions if r.included] == [(code, 17.25)]


@pytest.mark.parametrize("status, verdict, expected", [
    ("failed", None, None),
    ("success", None, None),
    ("success", "unknown", None),
    ("success", "harmless", 0),
    ("partial", "unknown", None),
    ("partial", "harmless", 0),
    ("partial", "malicious", 65),
])
def test_data_sufficiency_and_zero_are_distinct(status, verdict, expected):
    results = () if verdict is None else (ProviderResult("virustotal", verdict),)
    result = risk(*inputs(*results, status=status))
    assert result.score == expected
    if expected in (None, 0):
        assert not any(row.included for row in result.contributions)


def test_unavailable_provenance_does_not_erase_risk_or_prove_independence():
    pair = inputs(*independent_events(), evidence=[], target=IP)
    assert pair[1].evidence_context.provenance_status == "unavailable"
    assert risk(*pair).score == 65


def test_conflict_and_partial_collection_never_add_risk():
    pair = inputs(ProviderResult("virustotal", "malicious"),
                  ProviderResult("alienvault_otx", "harmless"), status="partial")
    quality = {"REP_VERDICT_CONFLICT", "REP_PARTIAL_COLLECTION"}
    assert quality <= {finding.code for finding in pair[0].findings}
    result = risk(*pair)
    assert result.score == 65
    assert [r.code for r in result.contributions if r.included] == [MALICIOUS]
    assert all(r.points == 0 for r in result.contributions if r.code in quality)


@pytest.mark.parametrize("with_known", [False, True])
def test_unsupported_code_is_explained_and_cannot_imply_safety(with_known):
    verdict = "malicious" if with_known else "harmless"
    analysis, context = inputs(ProviderResult("virustotal", verdict))
    unknown = additional_finding("REP_FUTURE_THREAT")
    analysis.findings.append(unknown)
    result = risk(analysis, context)
    assert result.score == (65 if with_known else None)
    excluded = [r for r in result.contributions if r.code == unknown.code]
    assert len(excluded) == 1
    assert not excluded[0].included and excluded[0].reason.strip()


def test_correlated_candidates_retain_points_without_increasing_score():
    item = ProviderResult("openphish", "malicious", phishing_indicators=[PHISH_URL],
                          blacklist_matches=["openphish"])
    result = risk(*inputs(item, evidence=[item], target=PHISH_URL))
    assert result.score == 65
    assert {r.code: (r.points, r.included) for r in result.contributions} == {
        MALICIOUS: (65, True), PHISH: (60, False), "REP_BLACKLIST_MATCH": (30, False),
    }
    assert all(r.reason.strip() for r in result.contributions)


@pytest.mark.parametrize("blacklist, malware, expected", [
    (30, 65, 75.5), (60, 65, 86), (35, 65, 77.25), (100, 65, 100), (0, 65, 65),
])
def test_independent_events_combine_and_zero_weight_is_disabled(blacklist, malware, expected):
    events = independent_events()
    config = ScoringConfig(risk_weights=RiskWeights(blacklist=blacklist, malware=malware))
    result = risk(*inputs(*events, evidence=events, target=IP), config=config)
    assert result.score == expected
    counted = {row.code: row.points for row in result.contributions if row.included}
    assert counted == ({BLACKLIST: blacklist, MALWARE: malware} if blacklist
                       else {MALWARE: malware})
    if blacklist == 0:
        assert any(r.code == BLACKLIST and not r.included and r.points == 0
                   for r in result.contributions)


@pytest.mark.parametrize("points, expected", [
    ((60, 65, 30), 90.20),
    # İlk iki puanı birleştirip erken yuvarlamak 42.13 üretir.
    ((12.34, 23.45, 13.75), 42.12),
])
def test_three_independent_contributions_round_only_at_the_end(monkeypatch, points, expected):
    from modules.reputation.scoring import risk as module

    # Birleştirme formülünü korelasyondan ayrı sınar.
    rows = tuple(
        RiskContribution(code=code, group=f"event-{i}", points=value, included=True, reason="Test")
        for i, (code, value) in enumerate(zip((PHISH, MALWARE, BLACKLIST), points), 1)
    )
    monkeypatch.setattr(module, "correlate_findings", lambda *args, **kwargs: rows)
    result = risk(*inputs(ProviderResult("virustotal", "malicious")))
    assert result.score == expected
    assert result.contributions == rows


def test_single_weight_retains_precision_even_when_final_score_is_rounded():
    config = ScoringConfig(risk_weights=RiskWeights(malicious_verdict=62.346))
    result = risk(*inputs(ProviderResult("virustotal", "malicious")), config=config)
    assert result.score == 62.35
    assert [r.points for r in result.contributions if r.included] == [62.346]



def test_partial_evidence_does_not_create_an_independent_blacklist_event():
    verified, extra = independent_events()
    analysis, context = inputs(verified, extra, evidence=[verified], target=IP)
    assert context.evidence_context.provenance_status == "partial"
    assert "abuseipdb" in context.blacklist_matches
    result = risk(analysis, context)
    assert result.score == 65
    assert [(r.code, r.points) for r in result.contributions if r.included] == [(MALWARE, 65)]
    # Kaynağı doğrulanamayan kayıt kaybolmaz, bağlam olarak açıklanır.
    assert "REP_CONTEXT_ONLY" in {f.code for f in analysis.findings}


def test_order_duplicate_and_same_event_anomaly_do_not_change_risk():
    events = independent_events()
    analysis, context = inputs(*events, evidence=events, target=IP)
    before = analysis.model_dump(), context.model_dump()
    first = risk(analysis, context)
    assert first.score == 75.5
    assert first == risk(analysis, context)
    assert before == (analysis.model_dump(), context.model_dump())

    malware = next(f for f in analysis.findings if f.code == MALWARE)
    analysis.findings.reverse()
    assert risk(analysis, context).score == first.score
    analysis.findings.append(malware.model_copy(deep=True))
    assert risk(analysis, context).score == first.score
    anomaly = additional_finding("REP_NEW_MALWARE_INDICATOR", anomaly=True)
    anomaly.entity = IP
    anomaly.basis = {"new_indicators": [IP], "new_indicator_count": 1}
    analysis.findings.append(anomaly)
    repeated = risk(analysis, context)
    assert repeated.score == first.score
    assert not any(r.included and r.code == anomaly.code for r in repeated.contributions)


def test_confidence_weights_do_not_change_risk_or_contributions():
    events = independent_events()
    pair = inputs(*events, evidence=events, target=IP)
    changed = ScoringConfig(confidence_weights=ConfidenceWeights(
        provider_coverage=0, verdict_coverage=0, verdict_consistency=0,
        evidence_provenance=100, provider_diversity=0,
    ))
    original = risk(*pair)
    assert original.score == 75.5
    assert risk(*pair, config=changed) == original


@pytest.mark.parametrize("field, value", [
    ("assessment_id", UUID(int=1)), ("collection_id", UUID(int=2)),
    ("entity", "other.test"), ("collection_status", "partial"),
])
def test_risk_checks_collection_identity_before_returning_an_empty_score(field, value):
    analysis, context = inputs(ProviderResult("virustotal", "harmless"))
    setattr(analysis, field, value)
    with pytest.raises(ValueError):
        risk(analysis, context)


def test_risk_rejects_a_provider_verdict_contradicted_by_complete_evidence():
    analysis, _ = inputs(ProviderResult("virustotal", "malicious"))
    clean = ProviderResult("virustotal", "harmless")
    _, context = inputs(clean, evidence=[clean])
    assert context.evidence_context.provenance_status == "complete"
    with pytest.raises(ValueError):
        risk(analysis, context)


@pytest.mark.parametrize("verdict", ["malicious", "suspicious"])
def test_urlhaus_without_observed_url_is_not_a_current_threat(verdict):
    item = urlhaus(verdict)
    result = risk(*inputs(item, evidence=[item], target=PHISH_URL))
    assert result.score is None
    assert not any(r.included for r in result.contributions)


@pytest.mark.parametrize("verdict", ["malicious", "suspicious"])
def test_urlhaus_observed_url_does_not_stack_blacklist_verdict_and_malware(verdict):
    item = urlhaus(verdict, PHISH_URL)
    result = risk(*inputs(item, evidence=[item], target=PHISH_URL))
    assert result.score == 65
    assert [r.points for r in result.contributions if r.included] == [65]
    assert any(r.code == BLACKLIST and r.points == 30 for r in result.contributions)


def test_urlhaus_observed_url_can_favor_the_blacklist_weight():
    item = urlhaus("malicious", PHISH_URL, labels=("urlhaus", "a"))
    config = ScoringConfig(risk_weights=RiskWeights(blacklist=90))
    result = risk(*inputs(item, evidence=[item], target=PHISH_URL), config=config)
    assert result.score == 90
    assert [r.code for r in result.contributions if r.included] == [BLACKLIST]


def test_unverified_urlhaus_group_does_not_hide_a_direct_phishing_url():
    items = (
        urlhaus("malicious", labels=("urlhaus", "a")),
        ProviderResult("openphish", "unknown", phishing_indicators=[PHISH_URL]),
    )
    result = risk(*inputs(*items, evidence=items, target=PHISH_URL))
    assert result.score == 60
    assert {r.code for r in result.contributions if r.included} == {PHISH}
