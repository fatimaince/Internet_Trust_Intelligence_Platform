"""Risk ve güvenilirliğin mevcut tek bir bağlamda birlikte hesaplanması."""

from copy import deepcopy
from datetime import datetime, timezone
from importlib import import_module
from inspect import signature
from unittest.mock import Mock
from uuid import UUID

import pytest
import requests

from common.envelope import CollectionEnvelope
from modules.reputation.analyzers.engine import analyze_reputation
from modules.reputation.analyzers.findings import ReputationFinding
from modules.reputation.evidence.builder import build_evidence_context
from modules.reputation.providers import BaseProvider, ProviderResult
from modules.reputation.scoring import context as context_module
from modules.reputation.scoring import risk as risk_module
from modules.reputation.scoring.config import ConfidenceWeights, RiskWeights, ScoringConfig
from modules.reputation.scoring.models import ReputationScores


# İkinci kaynak yalnızca karar verir. URLhaus kararı çevrimiçi URL kaydı gerektirirdi.
SOURCES = ("virustotal", "independent_feed", "openphish")
TARGET = "https://example.test/Path?Key=Ab"
H, M, U = "harmless", "malicious", "unknown"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Skor motoru provider veya HTTP çağrısı yapamaz")

    for provider in BaseProvider.__subclasses__():
        monkeypatch.setattr(provider, "lookup", forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setattr(requests.Session, "send", forbidden)


def inputs(verdicts=(H, H, H), *, status="success"):
    results = [ProviderResult(name, verdict) for name, verdict in zip(SOURCES, verdicts)]
    envelope = CollectionEnvelope(
        assessment_id="a0000000-0000-4000-8000-000000000001",
        collection_id="c0000000-0000-4000-8000-000000000002",
        collected_at="2026-12-04T09:15:00Z", module="reputation", target=TARGET,
        sources=[item.provider for item in results], collection_status=status,
        raw_data={"indicators": [item.indicator() for item in results]},
    )
    record = envelope.model_dump()
    proof = build_evidence_context(envelope, results)
    context = context_module.build_scoring_context(
        record, evidence_context=proof, expected_providers=SOURCES,
    )
    return analyze_reputation(record, evidence_context=proof), context, record


def score(analysis, context, **options):
    from modules.reputation.scoring.engine import score_reputation

    result = score_reputation(analysis, context, **options)
    assert isinstance(result, ReputationScores)
    return result


@pytest.mark.parametrize("status, verdicts, risk, confidence", [
    ("success", (H, H, H), 0, 100),
    ("success", (M, M, M), 85, 100),
    ("success", (U, U, U), None, 0),
    ("partial", (M, M), 85, 70),
    ("failed", (), None, 0),
])
def test_engine_preserves_identity_time_and_score_semantics(status, verdicts, risk, confidence):
    analysis, context, record = inputs(verdicts, status=status)
    result = score(analysis, context)
    assert result.assessment_id == UUID(record["assessment_id"])
    assert result.collection_id == UUID(record["collection_id"])
    assert result.entity == TARGET
    assert result.observed_at == datetime(2026, 12, 4, 9, 15, tzinfo=timezone.utc)
    assert result.collection_status == status
    assert result.scoring_version == "1.1.0"
    assert result.risk.score == risk
    assert result.confidence.score == confidence


def watch(monkeypatch, engine, module, function):
    """Gerçek hesaplamayı koruyarak modül ve doğrudan importları izle."""
    spy = Mock(wraps=function)
    for owner in (module, engine):
        for name, value in vars(owner).items():
            if value is function:
                monkeypatch.setattr(owner, name, spy)
    return spy


@pytest.mark.parametrize("custom", [False, True])
def test_engine_calls_each_calculator_once_with_same_context_and_config(monkeypatch, custom):
    analysis, context, _ = inputs((M, M, U))
    engine = import_module("modules.reputation.scoring.engine")
    confidence_module = import_module("modules.reputation.scoring.confidence")
    calculate_risk = risk_module.calculate_risk
    calculate_confidence = confidence_module.calculate_confidence
    risk_spy = watch(monkeypatch, engine, risk_module, calculate_risk)
    confidence_spy = watch(monkeypatch, engine, confidence_module, calculate_confidence)
    build_spy = watch(monkeypatch, engine, context_module, context_module.build_scoring_context)

    config = ScoringConfig(scoring_version="9.9.9") if custom else None
    result = score(analysis, context, config=config)
    build_spy.assert_not_called()
    risk_spy.assert_called_once()
    confidence_spy.assert_called_once()
    risk_args = signature(calculate_risk).bind(
        *risk_spy.call_args.args, **risk_spy.call_args.kwargs
    ).arguments
    conf_args = signature(calculate_confidence).bind(
        *confidence_spy.call_args.args, **confidence_spy.call_args.kwargs
    ).arguments
    assert risk_args["analysis"] is analysis
    assert risk_args["context"] is conf_args["context"] is context
    cfg = risk_args["config"]
    assert isinstance(cfg, ScoringConfig)
    assert conf_args["config"] is cfg
    if custom:
        assert cfg is config
    assert result.scoring_version == cfg.scoring_version
    assert result.risk == calculate_risk(analysis, context, config=cfg)
    assert result.confidence == calculate_confidence(context, config=cfg)


def test_changing_confidence_weights_cannot_change_risk():
    analysis, context, _ = inputs((M, M, U))
    original = score(analysis, context)
    config = ScoringConfig(confidence_weights=ConfidenceWeights(
        provider_coverage=0, verdict_coverage=100, verdict_consistency=0,
        evidence_provenance=0, provider_diversity=0,
    ))
    changed = score(analysis, context, config=config)
    assert original.confidence.score == 86.67
    assert changed.confidence.score == 66.67
    assert changed.risk == original.risk
    assert changed.risk.score == 85


def test_changing_risk_weights_cannot_change_confidence():
    analysis, context, _ = inputs((M, M, U))
    original = score(analysis, context)
    config = ScoringConfig(risk_weights=RiskWeights(multiple_malicious=15))
    changed = score(analysis, context, config=config)
    assert (original.risk.score, changed.risk.score) == (85, 15)
    assert original.confidence == changed.confidence


@pytest.mark.parametrize("field, value", [
    ("assessment_id", UUID(int=1)), ("collection_id", UUID(int=2)),
    ("entity", TARGET.lower()), ("collection_status", "partial"),
])
def test_engine_rejects_mismatched_inputs(field, value):
    analysis, context, _ = inputs()
    setattr(analysis, field, value)
    with pytest.raises(ValueError):
        score(analysis, context)


def test_missing_history_and_anomaly_do_not_lower_current_confidence():
    analysis, context, record = inputs((M, M, U))
    missing = analyze_reputation(record, history=[])
    assert "REP_NO_BASELINE" in {f.code for f in missing.findings}
    expected = score(analysis, context)
    assert score(missing, context).confidence == expected.confidence
    analysis.findings.append(ReputationFinding(
        code="REP_NEW_MALICIOUS_VERDICT", entity=TARGET, category="anomaly",
        title="Yeni karar", severity="high", rationale="Önceki gözlemde yoktu",
        providers=["virustotal"], is_anomaly=True,
    ))
    result = score(analysis, context)
    assert result.confidence == expected.confidence
    assert result.risk.score == expected.risk.score


def test_deterministic_json_round_trip_and_no_input_mutation():
    analysis, context, record = inputs((M, M), status="partial")
    config = ScoringConfig(scoring_version="1.2.3")
    before = deepcopy(record), analysis.model_dump(), context.model_dump(), config.model_dump()
    first = score(analysis, context, config=config)
    assert first == score(analysis, context, config=config)
    assert first.scoring_version == "1.2.3"
    assert first.risk.contributions and first.confidence.components
    assert first.confidence.caps_applied
    assert ReputationScores.model_validate_json(first.model_dump_json()) == first
    assert before == (record, analysis.model_dump(), context.model_dump(), config.model_dump())
    assert record["analysis_result"] is None and record["normalized_data"] is None
    assert "risk" not in record and "confidence" not in record
