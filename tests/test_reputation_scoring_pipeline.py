"""Gerçek Reputation akışı. Yalnızca sağlayıcı yanıtları sentetiktir."""

import json
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta
from unittest.mock import Mock
from uuid import UUID

import pytest
import requests

from common.envelope import CollectionEnvelope, empty_raw_data
from modules.reputation import collector
from modules.reputation.analyzers.engine import analyze_reputation
from modules.reputation.anomaly.snapshot import snapshot_from_record
from modules.reputation.evidence.builder import build_evidence_context
from modules.reputation.evidence.models import ReputationEvidenceContext
from modules.reputation.providers import BaseProvider, ProviderError, ProviderResult
from modules.reputation.scoring.config import ConfidenceWeights, RiskWeights, ScoringConfig
from modules.reputation.scoring.context import build_scoring_context
from modules.reputation.scoring.engine import score_reputation
from modules.reputation.scoring.models import ReputationScores, ReputationScoringContext


ASSESSMENT = "a0000000-0000-4000-8000-000000000001"
TARGET = "https://example.test/Pay?Key=Ab"
OTHER = "https://example.test/download"
# Karar testlerinde ikinci kaynak nötrdür. URLhaus kararı çevrimiçi URL kaydı ister.
SOURCES = ("virustotal", "independent_feed", "openphish")
FEEDS = ("virustotal", "urlhaus", "openphish")
M, S, H, U = "malicious", "suspicious", "harmless", "unknown"


@dataclass(frozen=True)
class FailedLookup:
    provider: str


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Gerçek sağlayıcı, dosyaya kayıt veya HTTP çağrısı yapılamaz")

    for cls in BaseProvider.__subclasses__():
        monkeypatch.setattr(cls, "lookup", forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setattr(requests.Session, "send", forbidden)
    monkeypatch.setattr(collector, "build_providers", forbidden)
    monkeypatch.setattr(collector, "save_record", forbidden)


@pytest.fixture
def gather():
    """Her toplama için çağrı sayısını puanlamalar bittikten sonra denetle."""
    tracked = []

    def run(*results, legacy=False, unsupported=()):
        providers = []
        for item in results:
            provider = Mock(spec=BaseProvider)
            provider.name = item.provider
            provider.configured = True
            supported = item.provider not in unsupported
            provider.supports.return_value = supported
            if isinstance(item, ProviderResult):
                provider.lookup.return_value = item
            else:
                provider.lookup.side_effect = ProviderError("Sentetik zaman aşımı")
            tracked.append((provider, supported, item, deepcopy(item)))
            providers.append(provider)

        if legacy:
            return collector.collect(TARGET, ASSESSMENT, providers)
        return collector.collect_with_evidence(TARGET, ASSESSMENT, providers)

    yield run

    for provider, supported, item, original in tracked:
        if supported:
            provider.lookup.assert_called_once()
            assert provider.lookup.call_args.args[0].original == TARGET
        else:
            provider.lookup.assert_not_called()
        assert item == original


def feeds(malware_url=None):
    """Kararsız üç kaynak. URLhaus kaydı verilirse çevrimiçidir."""
    urls = [malware_url] if malware_url else []
    return [
        ProviderResult("virustotal", U),
        ProviderResult("urlhaus", U, malware_indicators=urls,
                       url_metadata={url: ("online", None) for url in urls}),
        ProviderResult("openphish", U),
    ]


def responses(*verdicts):
    """None, karar yokluğundan farklı olarak sentetik sorgu hatasıdır."""
    items = []
    for name, verdict in zip(SOURCES, verdicts):
        if verdict is None:
            items.append(FailedLookup(name))
        else:
            items.append(ProviderResult(name, verdict))
    return items


def evaluate(record, evidence, expected=SOURCES, *, history=None, config=None):
    before = deepcopy(record)
    proof_before = evidence.model_dump() if evidence is not None else None
    analysis = analyze_reputation(record, history=history, evidence_context=evidence)
    context = build_scoring_context(
        record, evidence_context=evidence, expected_providers=expected,
    )
    scores = score_reputation(analysis, context, config=config)
    assert record == before
    if evidence is not None:
        assert evidence.model_dump() == proof_before
    return analysis, context, scores


@pytest.mark.parametrize("verdicts, status, risk, confidence", [
    ((H, H, H), "success", 0, 100),
    ((M, M, M), "success", 85, 100),
    ((S, S, S), "success", 35, 87.5),
    ((U, U, U), "success", None, 0),
    ((M, M, H), "success", 85, 86.67),
    ((M, M, None), "partial", 85, 70),
    ((None, None, None), "failed", None, 0),
])
def test_collection_to_scores(gather, verdicts, status, risk, confidence):
    record, evidence = gather(*responses(*verdicts))
    analysis, context, scores = evaluate(record, evidence)
    assert record["collection_status"] == status
    assert record["sources"] == [n for n, v in zip(SOURCES, verdicts) if v is not None]
    assert evidence.provenance_status == ("unavailable" if status == "failed" else "complete")
    assert scores.risk.score == risk
    assert scores.confidence.score == confidence
    for item in (evidence, analysis, context, scores):
        assert item.assessment_id == UUID(ASSESSMENT)
        assert item.collection_id == UUID(record["collection_id"])
        assert item.entity == TARGET
        assert item.collection_status == status
    instant = datetime.fromisoformat(record["collected_at"].replace("Z", "+00:00"))
    assert evidence.observed_at == context.observed_at == scores.observed_at == instant
    if M in verdicts and H in verdicts:
        assert "REP_VERDICT_CONFLICT" in {f.code for f in analysis.findings}
        assert [r.code for r in scores.risk.contributions if r.included] == [
            "REP_MULTIPLE_MALICIOUS"
        ]


@pytest.mark.parametrize("malware_url, expected_risk", [
    (None, 60), (TARGET, 65), (OTHER, 60),
])
def test_unknown_verdict_preserves_threats_and_only_counts_the_exact_target(
    gather, malware_url, expected_risk,
):
    results = feeds(malware_url)
    results[0].phishing_indicators = [TARGET]
    results[2].phishing_indicators = [TARGET]
    record, evidence = gather(*results)
    assert record["raw_data"]["phishing_indicators"] == [TARGET]
    assert {obs.value_type for p in evidence.providers for obs in p.observations
            if obs.indicator_category == "phishing"} == {"url", "target"}
    analysis, _, scores = evaluate(record, evidence, FEEDS)
    assert scores.risk.score == expected_risk
    assert scores.confidence.score == 40
    counted = [row for row in scores.risk.contributions if row.included]
    assert len(counted) == 1
    codes = {f.code for f in analysis.findings}
    assert ("REP_MALWARE_DETECTED" in codes) == (malware_url == TARGET)
    assert ("REP_CONTEXT_ONLY" in codes) == (malware_url == OTHER)


def test_partial_evidence_keeps_supported_events_without_inventing_a_third(gather):
    results = feeds(TARGET)
    results[0].phishing_indicators = [TARGET]
    # OpenPhish için malware eşlemesi yok. Diğer iki ilişki korunmalı.
    results[2].malware_indicators = ["unmapped"]
    record, evidence = gather(*results)
    assert record["collection_status"] == "success"
    assert evidence.provenance_status == "partial"
    _, context, scores = evaluate(record, evidence, FEEDS)
    assert "unmapped" in context.malware_indicators
    assert all(obs.value != "unmapped" for p in evidence.providers for obs in p.observations)
    # Phishing ve malware aynı URL'ye ait. Tek olay bir kez puanlanır.
    assert scores.risk.score == 65
    assert sorted((row.points, row.included) for row in scores.risk.contributions
                  if row.points) == [(60, False), (65, True)]
    provenance = next(c for c in scores.confidence.components if c.name == "evidence_provenance")
    assert provenance.value == 0.5
    assert scores.confidence.score == 40


def test_legacy_collect_supports_missing_and_unavailable_evidence(gather):
    record = gather(*responses(M, M, M), legacy=True)
    assert isinstance(record, dict)
    unavailable = build_evidence_context(CollectionEnvelope.model_validate(record), [])
    assert unavailable.provenance_status == "unavailable"
    _, _, explicit = evaluate(record, unavailable)
    _, context, legacy = evaluate(record, None, expected=None)
    assert context.evidence_context is None and context.expected_providers is None
    assert explicit.risk.score == legacy.risk.score == 85
    assert explicit.confidence.score == 75
    assert legacy.confidence.score == 70


def test_unsupported_provider_is_not_queried_or_expected(gather):
    skipped = ProviderResult("abuseipdb", M)
    record, evidence = gather(*responses(H, H, H), skipped, unsupported=("abuseipdb",))
    _, context, scores = evaluate(record, evidence, expected=SOURCES)
    assert "abuseipdb" not in context.sources
    assert scores.risk.score == 0
    assert scores.confidence.score == 100


def test_history_adds_real_anomalies_without_rescoring_the_current_event(gather):
    record, evidence = gather(*responses(M, M, H))
    old = deepcopy(record)
    old["assessment_id"] = "b0000000-0000-4000-8000-000000000002"
    old["collection_id"] = "c0000000-0000-4000-8000-000000000003"
    observed = datetime.fromisoformat(record["collected_at"].replace("Z", "+00:00"))
    old["collected_at"] = (observed - timedelta(days=1)).isoformat()
    for indicator in old["raw_data"]["indicators"]:
        indicator["verdict"] = H
    old_proof = evidence.model_copy(update={
        "assessment_id": UUID(old["assessment_id"]),
        "collection_id": UUID(old["collection_id"]),
        "observed_at": observed - timedelta(days=1),
        "providers": tuple(p.model_copy(update={"verdict": H}) for p in evidence.providers),
    })
    snapshot = snapshot_from_record(old, evidence_context=old_proof)
    before = snapshot.model_dump()

    _, _, current = evaluate(record, evidence)
    empty_analysis, _, empty = evaluate(record, evidence, history=[])
    analysis, _, with_history = evaluate(record, evidence, history=[snapshot])
    assert "REP_NO_BASELINE" in {f.code for f in empty_analysis.findings}
    changed = next(f for f in analysis.findings if f.code == "REP_NEW_MALICIOUS_VERDICT")
    assert changed.is_anomaly
    assert changed.basis["previous_collection_id"] == old["collection_id"]
    assert changed.basis["current_collection_id"] == record["collection_id"]
    assert with_history.collection_id == current.collection_id
    assert with_history.risk.score == empty.risk.score == current.risk.score == 85
    assert with_history.confidence == empty.confidence == current.confidence
    assert [r.code for r in with_history.risk.contributions if r.included] == [
        "REP_MULTIPLE_MALICIOUS"
    ]
    assert snapshot.model_dump() == before


def test_same_collection_can_be_rescored_with_independent_settings(gather):
    record, evidence = gather(*responses(M, M, U))
    analysis, context, original = evaluate(record, evidence)
    before = analysis.model_dump(), context.model_dump()
    risk_cfg = ScoringConfig(scoring_version="1.2.3", risk_weights=RiskWeights(
        multiple_malicious=45,
    ))
    confidence_cfg = ScoringConfig(confidence_weights=ConfidenceWeights(
        provider_coverage=0, verdict_coverage=100, verdict_consistency=0,
        evidence_provenance=0, provider_diversity=0,
    ))
    changed_risk = score_reputation(analysis, context, config=risk_cfg)
    changed_confidence = score_reputation(analysis, context, config=confidence_cfg)
    assert (original.risk.score, changed_risk.risk.score) == (85, 45)
    assert changed_risk.scoring_version == "1.2.3"
    assert original.confidence == changed_risk.confidence
    assert original.risk == changed_confidence.risk
    assert (original.confidence.score, changed_confidence.confidence.score) == (86.67, 66.67)
    assert score_reputation(analysis, context) == original
    assert (analysis.model_dump(), context.model_dump()) == before


def test_shared_json_is_unchanged_and_serialized_inputs_reproduce_scores(gather):
    results = responses(M, U, H)
    results[0].phishing_indicators = [TARGET]
    record, evidence = gather(*results)
    raw_json = json.dumps(record, sort_keys=True)
    assert set(record) == set(CollectionEnvelope.model_fields)
    assert record["schema_version"] == "1.0"
    assert record["normalized_data"] is record["analysis_result"] is None
    assert set(record["raw_data"]) == set(empty_raw_data("reputation"))
    assert CollectionEnvelope.model_validate_json(raw_json).model_dump() == record

    analysis, context, scores = evaluate(record, evidence)
    proof = ReputationEvidenceContext.model_validate_json(evidence.model_dump_json())
    _, _, replay = evaluate(json.loads(raw_json), proof)
    restored = ReputationScoringContext.model_validate_json(context.model_dump_json())
    assert score_reputation(analysis, restored) == replay == scores
    assert ReputationScores.model_validate_json(scores.model_dump_json()) == scores
    assert json.dumps(record, sort_keys=True) == raw_json


def test_provider_order_does_not_change_contributions_or_confidence(gather):
    results = feeds(TARGET)
    results[0].phishing_indicators = [TARGET]
    results[2].phishing_indicators = [TARGET]
    first = gather(*results)
    second = gather(*reversed(results))
    _, _, a = evaluate(*first, expected=FEEDS)
    _, _, b = evaluate(*second, expected=FEEDS[::-1])
    assert a.risk.score == 65
    # Bunlar farklı collection kayıtlarıdır. Yalnızca puanları ve açıklamaları karşılaştır.
    assert a.collection_id != b.collection_id
    assert a.risk == b.risk
    assert a.confidence == b.confidence


def test_evidence_and_analysis_from_another_collection_cannot_be_mixed(gather):
    one, proof_one = gather(*responses(M, M, H))
    two, proof_two = gather(*responses(M, M, H))
    assert one["assessment_id"] == two["assessment_id"]
    assert one["collection_id"] != two["collection_id"]
    with pytest.raises(ValueError):
        build_scoring_context(one, evidence_context=proof_two, expected_providers=SOURCES)
    context = build_scoring_context(one, evidence_context=proof_one, expected_providers=SOURCES)
    with pytest.raises(ValueError):
        score_reputation(analyze_reputation(two), context)
