"""Paket 1 servis akışı ve üç API test dosyasının çevrimdışı sınırları."""

import inspect
import os
import socket
import sqlite3
from datetime import datetime, timedelta
from typing import get_type_hints
from unittest.mock import Mock
from uuid import UUID

import dotenv
import pytest
import requests

import common
from common import envelope
from modules.reputation import collector, integration
from modules.reputation.analyzers import engine as analyzer
from modules.reputation.providers import BaseProvider, ProviderError, ProviderResult
from modules.reputation.scoring import context, engine as scoring
from modules.reputation.scoring.models import ConfidenceScore, RiskScore


ASSESSMENT = UUID("a0000000-0000-4000-8000-000000000001")
OTHER = UUID("b0000000-0000-4000-8000-000000000002")
TARGET = "example.test"


def forbidden(*args, **kwargs):
    pytest.fail("Gerçek sağlayıcı, ağ, yapılandırma veya kayıt erişimi yasak")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    # API modülleri ancak bu korumalar kurulduktan sonra içe aktarılır.
    monkeypatch.setattr(os, "environ", {})
    monkeypatch.setattr(collector, "PROVIDERS", {})
    for owner, names in (
        (socket, ("getaddrinfo", "gethostbyname", "create_connection")),
        (socket.socket, ("connect", "connect_ex", "sendto")),
        (requests.Session, ("request", "send")),
        (dotenv, ("load_dotenv", "dotenv_values")),
        (dotenv.main, ("load_dotenv", "dotenv_values")),
        (sqlite3, ("connect",)),
        (sqlite3.dbapi2, ("connect",)),
        (collector, ("save_json", "save_record")),
        (common, ("save_record",)),
        (envelope, ("save_record",)),
        (BaseProvider, ("__init__", "_request")),
    ):
        for name in names:
            monkeypatch.setattr(owner, name, forbidden)
    for cls in BaseProvider.__subclasses__():
        monkeypatch.setattr(cls, "lookup", forbidden)


def provider(name, *, supported=True, configured=True, error=None):
    fake = Mock(spec=BaseProvider)
    fake.name = name
    fake.configured = configured
    fake.supports.return_value = supported
    fake.lookup.side_effect = error
    fake.lookup.return_value = ProviderResult(name, "harmless")
    return fake


def replace_call(monkeypatch, service, owner, name, replacement):
    """Hem modül erişimini hem doğrudan içe aktarılan işlevi izle."""
    original = getattr(owner, name)
    for alias, value in vars(service).items():
        if value is original:
            monkeypatch.setattr(service, alias, replacement)
    monkeypatch.setattr(owner, name, replacement)


def load_service(monkeypatch, *, built=None):
    import app.services.reputation_analysis as reputation_analysis

    factory = Mock(side_effect=forbidden) if built is None else Mock(return_value=built)
    replace_call(monkeypatch, reputation_analysis, collector, "build_providers", factory)
    return reputation_analysis, factory


def watch(monkeypatch, service, owner, name):
    original = getattr(owner, name)
    spy = Mock(wraps=original)
    replace_call(monkeypatch, service, owner, name, spy)

    def arguments():
        spy.assert_called_once()
        bound = inspect.signature(original).bind(*spy.call_args.args, **spy.call_args.kwargs)
        bound.apply_defaults()
        return bound.arguments

    return arguments


def test_public_service_signature(monkeypatch):
    service, _ = load_service(monkeypatch)
    from app.schemas.reputation import ReputationAnalyzeResponse
    from app.services.reputation_history import ReputationHistory

    run = service.run_reputation_analysis
    params = inspect.signature(run).parameters
    assert list(params) == ["target", "assessment_id", "providers", "history"]
    assert params["target"].kind == inspect.Parameter.POSITIONAL_OR_KEYWORD
    assert params["target"].default is inspect.Parameter.empty
    for name in ("assessment_id", "providers", "history"):
        assert params[name].kind == inspect.Parameter.KEYWORD_ONLY
        assert params[name].default is None
    assert get_type_hints(run) == {
        "target": str, "assessment_id": UUID | None,
        "providers": list[BaseProvider] | None, "history": ReputationHistory | None,
        "return": ReputationAnalyzeResponse,
    }


@pytest.mark.parametrize(("scenario", "status", "code"), [
    ("ok", "success", None),
    ("mixed", "partial", "collection_partial"),
    ("error", "failed", "collection_failed"),
    ("unconfigured", "failed", "collection_failed"),
    ("unsupported", "failed", "collection_failed"),
    ("empty", "failed", "collection_failed"),
])
def test_one_collection_and_consistent_result(monkeypatch, scenario, status, code):
    service, factory = load_service(monkeypatch)
    from app.schemas.reputation import ReputationAnalyzeResponse

    good = provider("virustotal")
    broken = provider("urlhaus", error=ProviderError("synthetic"))
    missing = provider("alienvault_otx", configured=False)
    unsupported = provider("abuseipdb", supported=False)
    providers, expected = {
        "ok": ([good, unsupported], {"virustotal"}),
        "mixed": ([good, broken, missing, unsupported], {"virustotal", "urlhaus", "alienvault_otx"}),
        "error": ([broken], {"urlhaus"}),
        "unconfigured": ([missing], {"alienvault_otx"}),
        "unsupported": ([unsupported], None),
        "empty": ([], None),
    }[scenario]
    queried = [item for item in (good, broken) if item in providers]
    replace_call(monkeypatch, service, collector, "collect", forbidden)
    collect = watch(monkeypatch, service, collector, "collect_with_evidence")
    analyze = watch(monkeypatch, service, analyzer, "analyze_reputation")
    build = watch(monkeypatch, service, context, "build_scoring_context")
    score = watch(monkeypatch, service, scoring, "score_reputation")
    convert = watch(monkeypatch, service, integration, "to_reputation_module_result")

    response = service.run_reputation_analysis(TARGET, assessment_id=ASSESSMENT, providers=providers)
    factory.assert_not_called()
    for item in (good, broken, missing, unsupported):
        assert item.lookup.call_count == int(item in queried)
    assert collect()["assessment_id"] == str(ASSESSMENT)
    analysis_args, context_args, score_args, conversion = analyze(), build(), score(), convert()
    assert analysis_args["history"] is None and conversion["history"] is None
    record = analysis_args["record"]
    assert record == context_args["record"]
    assert record["module"] == "reputation"
    assert record["target"] == TARGET
    assert record["collection_status"] == status
    assert UUID(record["assessment_id"]) == ASSESSMENT
    collection_id = UUID(record["collection_id"])
    assert collection_id != ASSESSMENT
    evidence = context_args["evidence_context"]
    ctx = score_args["context"]
    assert evidence is not None and ctx.evidence_context == evidence
    assert {item.provider for item in evidence.providers} == set(record["sources"])
    if expected is None:
        assert context_args["expected_providers"] is None
        assert ctx.expected_providers is None
    else:
        assert set(ctx.expected_providers) == expected
    assert conversion["analysis"] == score_args["analysis"]
    assert conversion["context"] == ctx
    scores = conversion["scores"]
    for item in (evidence, ctx, conversion["analysis"], scores, response):
        assert item.assessment_id == ASSESSMENT
        assert item.collection_id == collection_id
        assert item.collection_status == status
    assert isinstance(response, ReputationAnalyzeResponse)
    assert response.collected_at == datetime.fromisoformat(record["collected_at"].replace("Z", "+00:00"))
    assert response.collected_at.utcoffset() == timedelta(0)
    assert response.score_model_version == scores.scoring_version
    assert response.rules_version == conversion["analysis"].rules_version
    assert response.sources == tuple(record["sources"])
    assert response.analysis_id not in {response.assessment_id, response.collection_id}
    assert response.persistence_status == "not_attempted"
    assert response.error_code == code
    result = response.module_result
    assert result.module == "reputation"
    assert result.analyzed_at == conversion["analysis"].analyzed_at
    assert result.risk_score == scores.risk.score
    assert result.confidence_score == scores.confidence.score
    if status == "failed":
        assert result.risk_score is None and result.confidence_score == 0
    else:
        assert result.risk_score == 0 and result.confidence_score > 0


def test_none_builds_providers_and_generates_new_ids(monkeypatch):
    fake = provider("openphish")
    service, factory = load_service(monkeypatch, built=[fake])
    first = service.run_reputation_analysis(TARGET)
    second = service.run_reputation_analysis(TARGET, providers=None)
    assert factory.call_count == fake.lookup.call_count == 2
    ids = {
        first.assessment_id, second.assessment_id, first.collection_id, second.collection_id,
        first.analysis_id, second.analysis_id,
    }
    assert len(ids) == 6 and all(isinstance(value, UUID) for value in ids)


def test_duplicate_normalized_names_fail_before_any_lookup(monkeypatch):
    service, _ = load_service(monkeypatch)
    providers = [provider("openphish"), provider("urlhaus"), provider(" URLHaus ")]
    with pytest.raises(ValueError):
        service.run_reputation_analysis(TARGET, providers=providers)
    for item in providers:
        item.lookup.assert_not_called()


def test_score_and_version_are_transferred_without_recalculation(monkeypatch):
    service, _ = load_service(monkeypatch)
    original = scoring.score_reputation

    def custom_scores(*args, **kwargs):
        return original(*args, **kwargs).model_copy(update={
            "risk": RiskScore(score=41.25),
            "confidence": ConfidenceScore(score=57.75),
            "scoring_version": "9.8.7",
        })

    scorer = Mock(side_effect=custom_scores)
    replace_call(monkeypatch, service, scoring, "score_reputation", scorer)
    response = service.run_reputation_analysis(TARGET, providers=[provider("openphish")])
    scorer.assert_called_once()
    assert response.score_model_version == "9.8.7"
    assert response.module_result.risk_score == 41.25
    assert response.module_result.confidence_score == 57.75


@pytest.mark.parametrize("mismatch", ["assessment_id", "collection_id", "caller"])
def test_identity_mismatch_is_rejected(monkeypatch, mismatch):
    service, _ = load_service(monkeypatch)
    original = collector.collect_with_evidence

    def inconsistent(*args, **kwargs):
        record, evidence = original(*args, **kwargs)
        if mismatch == "caller":
            record["assessment_id"] = str(OTHER)
            return record, evidence.model_copy(update={"assessment_id": OTHER})
        return record, evidence.model_copy(update={mismatch: OTHER})

    replace_call(monkeypatch, service, collector, "collect_with_evidence", inconsistent)
    with pytest.raises(ValueError):
        service.run_reputation_analysis(TARGET, assessment_id=ASSESSMENT, providers=[provider("urlhaus")])
