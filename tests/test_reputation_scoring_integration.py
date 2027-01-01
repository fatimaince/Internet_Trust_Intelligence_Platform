"""Reputation analizinin ortak ModuleResult sözleşmesine dönüşümü."""

import json
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from itertools import islice, product
from unittest.mock import Mock
from urllib.parse import urlsplit
from uuid import UUID

import pytest
import requests

from app.schemas.integration import EvidenceItem, Finding, ModuleResult
from common import envelope
from modules.reputation import cleaner, collector, feature_engineering
from modules.reputation.analyzers import engine as analyzer
from modules.reputation.anomaly import detector
from modules.reputation.anomaly.snapshot import snapshot_from_record
from modules.reputation.evidence import builder
from modules.reputation.providers import BaseProvider, ProviderError, ProviderResult
from modules.reputation.scoring import confidence, risk
from modules.reputation.scoring import context as scoring_context
from modules.reputation.scoring import engine as scoring
from modules.reputation.scoring.config import ConfidenceWeights, RiskWeights, ScoringConfig


TARGET = "https://example.test/Pay"
ASSESSMENT = "a0000000-0000-4000-8000-000000000001"
# İkinci kaynak yalnızca karar verir. URLhaus kararı çevrimiçi URL kaydı gerektirirdi.
SOURCES = ("virustotal", "independent_feed", "openphish")
M, H, U = "malicious", "harmless", "unknown"
HISTORY = "reputation_history"
COLLECTION = "reputation_collection"


def forbidden(*args, **kwargs):
    pytest.fail("Gerçek ağ, kalıcı kayıt veya tekrarlanan işlem çağrısı")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    for provider in BaseProvider.__subclasses__():
        monkeypatch.setattr(provider, "lookup", forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setattr(requests.Session, "send", forbidden)
    monkeypatch.setattr(collector, "build_providers", forbidden)
    monkeypatch.setattr(collector, "save_json", forbidden)
    monkeypatch.setattr(collector, "save_record", forbidden)
    monkeypatch.setattr(envelope, "save_record", forbidden)


def pipeline(verdicts=(M, M, H), *, target=TARGET, phishing=None, legacy=False,
             with_history=False, config=None):
    """Gerçek collector'a yalnızca bellek içi sağlayıcılar verilir."""
    providers = []
    for name, verdict in zip(SOURCES, verdicts, strict=True):
        provider = Mock(spec=BaseProvider)
        provider.name = name
        provider.configured = True
        provider.supports.return_value = True
        if verdict is None:
            provider.lookup.side_effect = ProviderError("Sentetik hata")
        else:
            result = ProviderResult(name, verdict)
            if phishing and name == "openphish":
                result.phishing_indicators = [phishing]
            provider.lookup.return_value = result
        providers.append(provider)

    if legacy:
        record = collector.collect(target, ASSESSMENT, providers)
        proof = None
    else:
        record, proof = collector.collect_with_evidence(target, ASSESSMENT, providers)
    for provider in providers:
        provider.lookup.assert_called_once()
        provider.lookup.side_effect = forbidden

    history = {}
    if with_history:
        previous = deepcopy(record)
        previous["assessment_id"] = str(UUID(int=11))
        previous["collection_id"] = str(UUID(int=12))
        observed = datetime.fromisoformat(record["collected_at"].replace("Z", "+00:00"))
        previous["collected_at"] = (observed - timedelta(days=1)).isoformat()
        for item in previous["raw_data"]["indicators"]:
            item["verdict"] = H
        old_proof = proof and proof.model_copy(update={
            "assessment_id": UUID(int=11), "collection_id": UUID(int=12),
            "observed_at": observed - timedelta(days=1),
            "providers": tuple(p.model_copy(update={"verdict": H}) for p in proof.providers),
        })
        snapshot = snapshot_from_record(previous, evidence_context=old_proof)
        history[snapshot.collection_id] = snapshot

    analysis = analyzer.analyze_reputation(
        record, history=history.values() if history else None, evidence_context=proof,
    )
    context = scoring_context.build_scoring_context(
        record, evidence_context=proof, expected_providers=None if legacy else SOURCES,
    )
    scores = scoring.score_reputation(analysis, context, config=config)
    return analysis, context, scores, history


def convert(analysis, context, scores, history=None):
    from modules.reputation.integration import to_reputation_module_result

    result = to_reputation_module_result(analysis, context, scores, history=history)
    assert isinstance(result, ModuleResult)
    assert result.module == "reputation"
    assert result.analyzed_at == analysis.analyzed_at
    assert result.risk_score == scores.risk.score
    assert result.confidence_score == scores.confidence.score
    assert [f.code for f in result.findings] == [f.code for f in analysis.findings]
    return result


@pytest.mark.parametrize("verdicts, status, codes", [
    ((M, M, M), "success", ["REP_MULTIPLE_MALICIOUS"]),
    ((H, H, H), "success", []),
    ((U, U, U), "success", ["REP_INSUFFICIENT_DATA"]),
    ((M, M, None), "partial", ["REP_MULTIPLE_MALICIOUS", "REP_PARTIAL_COLLECTION"]),
    ((None, None, None), "failed", ["REP_INSUFFICIENT_DATA"]),
])
def test_real_collection_through_module_result(verdicts, status, codes):
    analysis, ctx, scores, _ = pipeline(verdicts)
    assert ctx.collection_status == status
    assert [f.code for f in analysis.findings] == codes
    result = convert(analysis, ctx, scores)
    assert result.entity == TARGET
    assert [f.code for f in result.findings] == codes
    for source, public in zip(analysis.findings, result.findings, strict=True):
        assert public.title == source.title and public.rationale == source.rationale
        assert public.severity == source.severity and public.is_anomaly == source.is_anomaly
        assert public.evidence
        assert all(e.observed_at == ctx.observed_at for e in public.evidence)
        if public.code == "REP_MULTIPLE_MALICIOUS":
            assert {e.source for e in public.evidence} == set(ctx.sources)
        else:
            assert {e.source for e in public.evidence} == {COLLECTION}
    if status == "failed":
        assert result.risk_score is None and result.confidence_score == 0
    elif U in verdicts:
        assert result.risk_score is None
    elif not codes:
        assert result.risk_score == 0 and result.findings == []
    else:
        assert result.risk_score > 0


@pytest.mark.parametrize("legacy", [True, False])
def test_unknown_with_indicator_preserves_risk_but_never_invents_ownership(legacy):
    inputs = pipeline((U, U, U), phishing=TARGET, legacy=legacy)
    result = convert(*inputs)
    assert result.risk_score > 0
    finding = next(f for f in result.findings if f.code == "REP_PHISHING_DETECTED")
    item, = finding.evidence
    assert item.source == (COLLECTION if legacy else "openphish")
    assert item.raw["value"] == TARGET


def test_custom_scores_are_transferred_without_using_default_weights():
    config = ScoringConfig(
        scoring_version="synthetic-version",
        risk_weights=RiskWeights(multiple_malicious=19),
        confidence_weights=ConfidenceWeights(
            provider_coverage=0, verdict_coverage=100, verdict_consistency=0,
            evidence_provenance=0, provider_diversity=0,
        ),
    )
    analysis, ctx, scores, _ = pipeline((M, M, U), config=config)
    defaults = scoring.score_reputation(analysis, ctx)
    assert scores.risk.score != defaults.risk.score
    assert scores.confidence.score != defaults.confidence.score
    result = convert(analysis, ctx, scores)
    assert scores.scoring_version == config.scoring_version
    assert config.scoring_version not in result.model_dump_json()


def test_only_the_matching_risk_contribution_is_public_even_for_correlated_findings():
    inputs = pipeline((M, H, M), phishing=TARGET)
    scores = inputs[2]
    rows = {row.code: row for row in scores.risk.contributions}
    assert {row.included for row in rows.values()} == {False, True}
    result = convert(*inputs)
    for finding in result.findings:
        row = rows[finding.code]
        expected = row.model_dump(include={"code", "group", "points", "included"})
        contributions = [e.raw["risk_contribution"] for e in finding.evidence
                         if e.raw and "risk_contribution" in e.raw]
        assert contributions and all(value == expected for value in contributions)
    payload = result.model_dump_json()
    for field in ("contributions", "components", "caps_applied", "uncapped_score",
                  "overlap_adjustment", "confidence", "scoring_version", "rules_version"):
        assert f'"{field}":' not in payload


def test_history_round_trip_preserves_times_ids_and_common_schema():
    analysis, ctx, scores, history = pipeline(with_history=True)
    previous, = history.values()
    changed = "REP_NEW_MALICIOUS_VERDICT"
    assert any(f.code == changed for f in analysis.findings)
    analysis.analyzed_at = ctx.observed_at + timedelta(minutes=5)
    result = convert(analysis, ctx, scores, history)
    document = json.loads(result.model_dump_json())
    assert set(document) == {
        "module", "entity", "risk_score", "confidence_score", "analyzed_at", "findings",
    }
    assert set(ModuleResult.model_fields) == set(document)
    for finding in document["findings"]:
        assert set(finding) == {"code", "title", "rationale", "severity", "is_anomaly", "evidence"}
        assert set(Finding.model_fields) == set(finding)
        for item in finding["evidence"]:
            assert set(item) == {"source", "entity", "observed_at", "description", "severity", "raw"}
            assert set(EvidenceItem.model_fields) == set(item)
            assert datetime.fromisoformat(item["observed_at"]).utcoffset() == timedelta(0)
    restored = ModuleResult.model_validate_json(result.model_dump_json())
    assert restored.model_dump(mode="json") == document
    assert restored.analyzed_at == analysis.analyzed_at
    assert restored.analyzed_at.utcoffset() == timedelta(0)
    anomaly = next(f for f in restored.findings if f.code == changed)
    assert anomaly.is_anomaly
    past = [e for e in anomaly.evidence if e.source == HISTORY]
    assert past and all(e.severity == "info" for e in past)
    for item in past:
        assert item.observed_at == previous.observed_at
        assert UUID(item.raw["previous_collection_id"]) == previous.collection_id
        assert UUID(item.raw["current_collection_id"]) == ctx.collection_id
    assert any(e.observed_at == ctx.observed_at for e in anomaly.evidence)
    assert all(obj.assessment_id == UUID(ASSESSMENT) for obj in (analysis, ctx, scores))
    assert analysis.collection_id == ctx.collection_id == scores.collection_id


def test_missing_history_keeps_comparison_while_conflicting_snapshot_fails():
    analysis, ctx, scores, history = pipeline(with_history=True)
    key, = history
    result = convert(analysis, ctx, scores)
    anomaly = next(f for f in result.findings if f.code == "REP_NEW_MALICIOUS_VERDICT")
    assert any(e.raw and e.raw.get("previous_collection_id") == str(key) for e in anomaly.evidence)
    wrong = history[key].model_copy(update={"entity": "https://other.test/"})
    with pytest.raises(ValueError, match="Inconsistent historical snapshot"):
        convert(analysis, ctx, scores, {key: wrong})


@pytest.mark.parametrize("owner, field", [
    ("analysis", "assessment_id"), ("analysis", "collection_id"),
    ("analysis", "entity"), ("analysis", "collection_status"),
    ("scores", "assessment_id"), ("scores", "collection_id"),
    ("scores", "entity"), ("scores", "collection_status"),
    ("scores", "observed_at"), ("finding", "entity"),
])
def test_mismatched_inputs_are_rejected_before_masking(owner, field):
    analysis, ctx, scores, _ = pipeline(target=TARGET + "?token=synthetic-one")
    replacements = {
        "assessment_id": UUID(int=70), "collection_id": UUID(int=71),
        "entity": TARGET + "?token=synthetic-two", "collection_status": "partial",
        "observed_at": ctx.observed_at + timedelta(seconds=1),
    }
    if owner == "scores":
        scores = scores.model_copy(update={field: replacements[field]})
    elif owner == "analysis":
        setattr(analysis, field, replacements[field])
    else:
        analysis.findings[0].entity = replacements[field]
    with pytest.raises(ValueError):
        convert(analysis, ctx, scores)


def test_conversion_does_not_rerun_any_upstream_stage(monkeypatch):
    inputs = pipeline(with_history=True)
    import modules.reputation.integration as integration
    import modules.reputation.evidence.generation as generation

    # Hem modül üzerinden hem de doğrudan içe aktarılan işlevleri yakala.
    blocked = (
        collector.collect, collector.collect_with_evidence, collector._collect_once,
        cleaner.clean_reputation_raw_data, feature_engineering.extract_features_from_cleaned,
        feature_engineering.extract_reputation_features, analyzer.analyze_reputation,
        detector.evaluate_reputation_anomalies, detector.detect_reputation_anomalies,
        detector.evaluate_anomaly_rules, builder.build_evidence_context,
        scoring_context.build_scoring_context, scoring.score_reputation,
        risk.calculate_risk, confidence.calculate_confidence,
    )
    for module in (collector, cleaner, feature_engineering, analyzer, detector, builder,
                   scoring_context, scoring, risk, confidence, integration, generation):
        for name, obj in tuple(vars(module).items()):
            if any(obj is function for function in blocked):
                monkeypatch.setattr(module, name, forbidden)
    result = convert(*inputs)
    assert any(f.is_anomaly and f.evidence for f in result.findings)


def test_repeat_conversion_rebuilds_evidence_without_mutation_or_accumulation():
    analysis, ctx, scores, history = pipeline(with_history=True)
    stale = EvidenceItem(
        source="stale", entity=TARGET, observed_at=ctx.observed_at, description="old result",
        raw={"provider_response": {"headers": [{"Authorization": "synthetic-canary"}]}},
    )
    analysis.findings[0].evidence.append(stale)

    def snapshot():
        return (analysis.model_dump(), ctx.model_dump(), scores.model_dump(),
                {key: value.model_dump() for key, value in history.items()})

    before = snapshot()
    first = convert(analysis, ctx, scores, history)
    payload = first.model_dump_json()
    assert "stale" not in payload and "synthetic-canary" not in payload
    assert first.findings[0].evidence
    second = convert(analysis, ctx, scores, history)
    assert second.model_dump_json() == payload == first.model_dump_json()
    assert snapshot() == before
    second.findings[0].evidence.clear()
    assert first.model_dump_json() == payload
    assert snapshot() == before


@pytest.mark.parametrize("unknown", [False, True], ids=["known", "unknown"])
def test_masks_all_public_fields_and_drops_nested_payloads_even_for_unknown_rules(unknown):
    url = "https://testuser:testpass@example.test/Pay?token=hiddenone&API_KEY=hiddentwo#hiddenend"
    analysis, ctx, _, _ = pipeline((U, U, U), target=url, phishing=url)
    finding = next(f for f in analysis.findings if f.code == "REP_PHISHING_DETECTED")
    if unknown:
        finding.code = "REP_FUTURE_RULE"
    finding.title = f"Alert {url}"
    finding.rationale = f"Check {url}"
    finding.basis["provider_response"] = {
        "data": [{"headers": {"Authorization": "hiddenauth"}, "body": "hiddenbody"}],
    }
    finding.evidence.append(EvidenceItem(
        source="https://source.test/?token=hiddensource", entity=url,
        observed_at=ctx.observed_at, description="hiddendescription",
        raw={"nested": [{"password": "hiddenpassword"}]},
    ))
    scores = scoring.score_reputation(analysis, ctx)
    before = analysis.model_dump(), ctx.model_dump(), scores.model_dump()
    result = convert(analysis, ctx, scores)
    public = next(f for f in result.findings if f.code == finding.code)
    assert public.title.startswith("Alert ") and public.rationale.startswith("Check ")
    if unknown:
        assert public.evidence == []
    else:
        item, = public.evidence
        assert item.source == "openphish"
        assert item.entity == result.entity
        assert item.raw["value"] == result.entity
    parts = urlsplit(result.entity)
    assert parts.netloc == "example.test" and parts.path == "/Pay"
    assert not parts.fragment and "@" not in result.entity
    payload = result.model_dump_json().lower()
    for marker in ("testuser", "testpass", "hiddenone", "hiddentwo", "hiddenend",
                   "hiddenauth", "hiddenbody", "hiddensource", "hiddendescription",
                   "hiddenpassword", "provider_response"):
        assert marker not in payload
    assert before == (analysis.model_dump(), ctx.model_dump(), scores.model_dump())


def test_per_finding_limit_survives_integration_with_risk_metadata():
    # Aynı hedefin eşdeğer yazımları. Farklı URL'ler doğrudan kanıt sayılmaz.
    hosts = ("".join(h) for h in product(*((c, c.upper()) for c in "exam")))
    values = sorted(TARGET.replace("exam", host) for host in islice(hosts, 12))
    provider = ProviderResult("openphish", M, phishing_indicators=values)
    record = envelope.CollectionEnvelope(
        assessment_id=ASSESSMENT, collection_id=str(UUID(int=17)),
        collected_at="2026-12-10T08:00:00Z", target=TARGET, module="reputation",
        sources=[provider.provider], collection_status="success",
        raw_data={"indicators": [provider.indicator()], "phishing_indicators": values},
    )
    proof = builder.build_evidence_context(record, [provider])
    analysis = analyzer.analyze_reputation(record.model_dump(), evidence_context=proof)
    ctx = scoring_context.build_scoring_context(record.model_dump(), evidence_context=proof)
    scores = scoring.score_reputation(analysis, ctx)
    result = convert(analysis, ctx, scores)
    by_code = {f.code: f.evidence for f in result.findings}
    items = by_code["REP_PHISHING_DETECTED"]
    assert len(items) == 10
    assert [e.raw["value"] for e in items[:9]] == values[:9]
    assert items[-1].source == COLLECTION and items[-1].raw["omitted_count"] == 3
    assert len(by_code["REP_MALICIOUS_VERDICT"]) == 1
    assert any("risk_contribution" in e.raw for e in items)


def unknown_rule_inputs(code):
    from modules.reputation.analyzers.findings import ReputationFinding

    url = TARGET + "?token=syntheticquery#syntheticfragment"
    analysis, ctx, _, _ = pipeline((H, H, H), target=url)
    analysis.findings.append(ReputationFinding(
        code=code, entity=url, category="indicator",
        title=f"Alert {url}", rationale=f"Check {url}",
    ))
    return analysis, ctx, scoring.score_reputation(analysis, ctx)


def test_I01_safe_unknown_code_survives_masking_and_json_round_trip():
    code = "REP_FUTURE-RULE.V2"
    inputs = unknown_rule_inputs(code)
    result = convert(*inputs)
    payload = result.model_dump_json()
    restored = ModuleResult.model_validate_json(payload)
    assert restored == result
    finding, = restored.findings
    assert finding.code == code and finding.evidence == []
    assert restored.entity.startswith(TARGET)
    assert finding.title.startswith("Alert ") and finding.rationale.startswith("Check ")
    assert "syntheticquery" not in payload and "syntheticfragment" not in payload


def test_I02_rejects_sensitive_unknown_code_without_echoing_it():
    inputs = unknown_rule_inputs("REP_FUTURE-RULE.V2?token=syntheticmarker")
    with pytest.raises(ValueError) as error:
        convert(*inputs)
    assert "syntheticmarker" not in str(error.value)
