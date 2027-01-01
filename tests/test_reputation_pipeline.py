"""Reputation modülü pipeline entegrasyon testleri."""

import uuid
from copy import deepcopy

import pytest
from modules.reputation.normalizer import normalize_reputation_features
from common.envelope import CollectionEnvelope
from modules.reputation.collector import collect
from modules.reputation.cleaner import clean_reputation_raw_data
from modules.reputation.feature_engineering import (
    extract_reputation_features,
)
from modules.reputation.providers import (
    BaseProvider,
    ProviderResult,
    ProviderError,
)
from modules.reputation.analyzers.engine import analyze_reputation
from modules.reputation.analyzers.findings import ReputationAnalysis
from modules.reputation.anomaly.snapshot import snapshot_from_record


class FakeProvider(BaseProvider):
    """Gerçek API çağrısı yapmadan örnek veri üretir."""

    def __init__(self, name, result=None, error=None):
        super().__init__(api_key="test_key")
        self.name = name
        self.result = result
        self.error = error

    def lookup(self, target):
        if self.error:
            raise self.error

        return self.result


def test_reputation_pipeline_success():
    assessment_id = str(uuid.uuid4())

    providers = [
        FakeProvider(
            "virustotal",
            ProviderResult(
                provider="virustotal",
                verdict="malicious",
                threat_type=" Phishing ",
                blacklist_matches=[" VirusTotal "],
                phishing_indicators=["fake_login"],
            ),
        ),
        FakeProvider(
            "alienvault_otx",
            ProviderResult(
                provider="alienvault_otx",
                verdict="harmless",
            ),
        ),
    ]

    record = collect("example.com", assessment_id, providers)

    CollectionEnvelope.model_validate(record)

    original = deepcopy(record)

    cleaned = clean_reputation_raw_data(record["raw_data"])

    features = extract_reputation_features(cleaned)

    assert record["assessment_id"] == assessment_id
    assert record["collection_status"] == "success"

    assert cleaned["indicators"][0]["threat_type"] == "phishing"
    assert cleaned["blacklist_matches"] == ["virustotal"]

    assert features["provider_count"] == 2
    assert features["malicious_count"] == 1
    assert features["harmless_count"] == 1
    assert features["malicious_ratio"] == pytest.approx(0.5)
    assert features["phishing_indicator_count"] == 1
    assert features["has_verdict_conflict"] is True

    normalized = normalize_reputation_features(features)

    assert normalized["malicious_ratio"] == pytest.approx(0.5)
    assert normalized["suspicious_ratio"] == pytest.approx(0.0)
    assert normalized["harmless_ratio"] == pytest.approx(0.5)
    assert normalized["unknown_ratio"] == pytest.approx(0.0)
    assert normalized["blacklist_normalized"] == pytest.approx(0.5)
    assert normalized["phishing_normalized"] == pytest.approx(0.5)
    assert normalized["malware_normalized"] == pytest.approx(0.0)
    assert normalized["verdict_conflict"] == 1.0

    assert record == original


def test_reputation_pipeline_partial():
    assessment_id = str(uuid.uuid4())

    providers = [
        FakeProvider(
            "virustotal",
            ProviderResult(
                provider="virustotal",
                verdict="suspicious",
            ),
        ),
        FakeProvider(
            "openphish",
            error=ProviderError("API unavailable"),
        ),
    ]

    record = collect("example.com", assessment_id, providers)

    cleaned = clean_reputation_raw_data(record["raw_data"])

    features = extract_reputation_features(cleaned)

    assert record["collection_status"] == "partial"
    assert record["error"] is not None
    assert features["provider_count"] == 1
    assert features["suspicious_count"] == 1
    assert features["suspicious_ratio"] == 1.0

    normalized = normalize_reputation_features(features)

    assert normalized["malicious_ratio"] == 0.0
    assert normalized["suspicious_ratio"] == 1.0
    assert normalized["harmless_ratio"] == 0.0
    assert normalized["unknown_ratio"] == 0.0
    assert normalized["verdict_conflict"] == 0.0


def test_reputation_pipeline_failed():
    assessment_id = str(uuid.uuid4())

    providers = [
        FakeProvider(
            "virustotal",
            error=ProviderError("API unavailable"),
        )
    ]

    record = collect("example.com", assessment_id, providers)

    cleaned = clean_reputation_raw_data(record["raw_data"])

    features = extract_reputation_features(cleaned)

    assert record["collection_status"] == "failed"
    assert features["provider_count"] == 0
    assert features["malicious_ratio"] is None
    assert features["suspicious_ratio"] is None
    assert features["has_verdict_conflict"] is False

    normalized = normalize_reputation_features(features)

    assert normalized["malicious_ratio"] is None
    assert normalized["suspicious_ratio"] is None
    assert normalized["harmless_ratio"] is None
    assert normalized["unknown_ratio"] is None
    assert normalized["blacklist_normalized"] == 0.0
    assert normalized["phishing_normalized"] == 0.0
    assert normalized["malware_normalized"] == 0.0
    assert normalized["verdict_conflict"] == 0.0

def test_full_pipeline_with_malicious_target():
    assessment_id = str(uuid.uuid4())
    target = "https://example.com/login"

    providers = [
        FakeProvider(
            "virustotal",
            ProviderResult(
                provider="virustotal",
                verdict="malicious",
                threat_type="phishing",
                phishing_indicators=[target],
            ),
        ),
        FakeProvider(
            "openphish",
            ProviderResult(
                provider="openphish",
                verdict="malicious",
                blacklist_matches=["openphish"],
                phishing_indicators=[target],
            ),
        ),
    ]

    record = collect(
        target,
        assessment_id,
        providers,
    )

    original = deepcopy(record)

    analysis = analyze_reputation(record)

    assert isinstance(analysis, ReputationAnalysis)
    assert analysis.collection_status == "success"
    assert analysis.entity == target

    assert str(analysis.assessment_id) == assessment_id

    assert str(analysis.collection_id) == (
        record["collection_id"]
    )

    codes = {
        finding.code
        for finding in analysis.findings
    }

    assert codes == {
        "REP_MULTIPLE_MALICIOUS",
        "REP_BLACKLIST_MATCH",
        "REP_PHISHING_DETECTED",
    }

    assert analysis.findings[0].severity == "critical"

    assert record == original


def test_full_pipeline_with_harmless_target():
    assessment_id = str(uuid.uuid4())

    providers = [
        FakeProvider(
            "virustotal",
            ProviderResult(
                provider="virustotal",
                verdict="harmless",
            ),
        ),
        FakeProvider(
            "alienvault_otx",
            ProviderResult(
                provider="alienvault_otx",
                verdict="harmless",
            ),
        ),
    ]

    record = collect(
        "example.com",
        assessment_id,
        providers,
    )

    analysis = analyze_reputation(record)

    assert analysis.collection_status == "success"
    assert analysis.findings == []
    assert analysis.entity == "example.com"
    assert str(analysis.assessment_id) == assessment_id


def test_full_pipeline_with_partial_collection():
    assessment_id = str(uuid.uuid4())

    providers = [
        FakeProvider(
            "virustotal",
            ProviderResult(
                provider="virustotal",
                verdict="malicious",
            ),
        ),
        FakeProvider(
            "openphish",
            error=ProviderError("API unavailable"),
        ),
    ]

    record = collect(
        "example.com",
        assessment_id,
        providers,
    )

    analysis = analyze_reputation(record)

    assert analysis.collection_status == "partial"

    codes = {
        finding.code
        for finding in analysis.findings
    }

    assert codes == {
        "REP_MALICIOUS_VERDICT",
        "REP_PARTIAL_COLLECTION",
    }

    assert analysis.findings[0].severity == "high"


def test_full_pipeline_with_failed_collection():
    assessment_id = str(uuid.uuid4())

    providers = [
        FakeProvider(
            "virustotal",
            error=ProviderError("API unavailable"),
        ),
        FakeProvider(
            "openphish",
            error=ProviderError("Connection timeout"),
        ),
    ]

    record = collect(
        "example.com",
        assessment_id,
        providers,
    )

    analysis = analyze_reputation(record)

    assert analysis.collection_status == "failed"
    assert len(analysis.findings) == 1

    finding = analysis.findings[0]

    assert finding.code == "REP_INSUFFICIENT_DATA"
    assert finding.category == "data_quality"
    assert finding.severity == "info"

    assert analysis.rules_evaluated == [
        "REP_INSUFFICIENT_DATA",
    ]


def _collect_anomaly_record(
    day,
    verdict,
    *,
    otx_available=True,
):
    """Farklı günlere ait örnek Reputation kayıtları oluşturur."""

    providers = [
        FakeProvider(
            "virustotal",
            ProviderResult(
                provider="virustotal",
                verdict=verdict,
            ),
        ),
    ]

    if otx_available:
        providers.append(
            FakeProvider(
                "alienvault_otx",
                ProviderResult(
                    provider="alienvault_otx",
                    verdict="harmless",
                ),
            )
        )
    else:
        providers.append(
            FakeProvider(
                "alienvault_otx",
                error=ProviderError("API unavailable"),
            )
        )

    record = collect(
        "example.com",
        str(uuid.uuid4()),
        providers,
    )

    record["collected_at"] = (
        f"2026-12-{day:02d}T12:00:00Z"
    )

    return record

def test_pipeline_detects_new_malicious_verdict():
    previous = _collect_anomaly_record(
        25,
        "harmless",
    )

    current = _collect_anomaly_record(
        26,
        "malicious",
    )

    previous_snapshot = snapshot_from_record(previous)

    analysis = analyze_reputation(
        current,
        history=[previous_snapshot],
    )

    codes = {
        finding.code
        for finding in analysis.findings
    }

    assert "REP_MALICIOUS_VERDICT" in codes
    assert "REP_NEW_MALICIOUS_VERDICT" in codes
    assert "REP_MALICIOUS_RATIO_SPIKE" in codes
    assert "REP_NEW_VERDICT_CONFLICT" in codes

    assert str(analysis.collection_id) == (
        current["collection_id"]
    )


def test_pipeline_unchanged_risk_is_not_new_anomaly():
    previous = _collect_anomaly_record(
        25,
        "malicious",
    )

    current = _collect_anomaly_record(
        26,
        "malicious",
    )

    analysis = analyze_reputation(
        current,
        history=[snapshot_from_record(previous)],
    )

    codes = {
        finding.code
        for finding in analysis.findings
    }

    assert "REP_MALICIOUS_VERDICT" in codes
    assert "REP_NEW_MALICIOUS_VERDICT" not in codes
    assert "REP_MALICIOUS_RATIO_SPIKE" not in codes
    assert "REP_NO_BASELINE" not in codes

    assert not any(
        finding.is_anomaly
        for finding in analysis.findings
    )


def test_pipeline_partial_collection_with_history():
    previous = _collect_anomaly_record(
        25,
        "harmless",
    )

    current = _collect_anomaly_record(
        26,
        "malicious",
        otx_available=False,
    )

    analysis = analyze_reputation(
        current,
        history=[snapshot_from_record(previous)],
    )

    codes = {
        finding.code
        for finding in analysis.findings
    }

    assert analysis.collection_status == "partial"
    assert "REP_PARTIAL_COLLECTION" in codes
    assert "REP_MALICIOUS_VERDICT" in codes
    assert "REP_NEW_MALICIOUS_VERDICT" in codes

    # Tek ortak sağlayıcı oran karşılaştırması için yetersiz.
    assert "REP_MALICIOUS_RATIO_SPIKE" not in codes
    assert "REP_MALICIOUS_RATIO_SPIKE" not in (
        analysis.rules_evaluated
    )


def test_pipeline_uses_comparable_history_per_rule():
    older = _collect_anomaly_record(
        24,
        "harmless",
    )

    recent = _collect_anomaly_record(
        25,
        "harmless",
        otx_available=False,
    )

    current = _collect_anomaly_record(
        26,
        "malicious",
    )

    analysis = analyze_reputation(
        current,
        history=[
            snapshot_from_record(older),
            snapshot_from_record(recent),
        ],
    )

    anomalies = {
        finding.code: finding
        for finding in analysis.findings
        if finding.is_anomaly
    }

    verdict_change = anomalies[
        "REP_NEW_MALICIOUS_VERDICT"
    ]

    ratio_spike = anomalies[
        "REP_MALICIOUS_RATIO_SPIKE"
    ]

    assert verdict_change.basis[
        "previous_collection_id"
    ] == recent["collection_id"]

    assert ratio_spike.basis[
        "previous_collection_id"
    ] == older["collection_id"]


def test_pipeline_empty_history_preserves_risk():
    current = _collect_anomaly_record(
        26,
        "malicious",
    )

    analysis = analyze_reputation(
        current,
        history=[],
    )

    codes = {
        finding.code
        for finding in analysis.findings
    }

    assert "REP_MALICIOUS_VERDICT" in codes
    assert "REP_NO_BASELINE" in codes

    assert not any(
        finding.is_anomaly
        for finding in analysis.findings
    )


def test_pipeline_failed_collection_with_history():
    previous = _collect_anomaly_record(
        25,
        "harmless",
    )

    current = collect(
        "example.com",
        str(uuid.uuid4()),
        [
            FakeProvider(
                "virustotal",
                error=ProviderError("API unavailable"),
            ),
        ],
    )

    analysis = analyze_reputation(
        current,
        history=[snapshot_from_record(previous)],
    )

    assert analysis.collection_status == "failed"

    assert [
        finding.code
        for finding in analysis.findings
    ] == ["REP_INSUFFICIENT_DATA"]

    assert not any(
        finding.is_anomaly
        for finding in analysis.findings
    )


# Collector ve Evidence Builder entegrasyonu

_ASSESSMENT = "7580db05-1cc7-4010-939c-5a14c401e825"
_LOGIN = "https://example.com/Login?Page=One"


@pytest.fixture
def evidence_collector():
    """Yeni arayüz olmadan da mevcut collect testlerinin çalışmasını sağla."""
    from modules.reputation.collector import collect_with_evidence

    return collect_with_evidence


@pytest.fixture
def context_spy(monkeypatch):
    from unittest.mock import Mock

    from modules.reputation import collector
    from modules.reputation.evidence import builder

    spy = Mock(wraps=builder.build_evidence_context)
    monkeypatch.setattr(builder, "build_evidence_context", spy)
    if hasattr(collector, "build_evidence_context"):
        monkeypatch.setattr(collector, "build_evidence_context", spy)
    return spy


def _tracked_provider(name, verdict="unknown", *, error=None, **fields):
    from unittest.mock import Mock

    result = ProviderResult(provider=name, verdict=verdict, **fields)
    provider = FakeProvider(name, result=result, error=error)
    provider.lookup = Mock(wraps=provider.lookup)
    return provider


def _phishing_source():
    return _tracked_provider(
        "openphish",
        "malicious",
        threat_type="phishing",
        reference="https://example.com/feed",
        blacklist_matches=["openphish"],
        phishing_indicators=[_LOGIN],
    )


def _assert_collection_contract(record):
    from common.envelope import empty_raw_data

    assert isinstance(record, dict)
    assert set(record) == set(CollectionEnvelope.model_fields)
    assert CollectionEnvelope.model_validate(record).model_dump() == record
    assert record["module"] == "reputation"
    assert record["schema_version"] == "1.0"
    assert record["assessment_id"] == _ASSESSMENT
    assert record["normalized_data"] is None
    assert record["analysis_result"] is None
    assert set(record["raw_data"]) == set(empty_raw_data("reputation"))
    for item in record["raw_data"]["indicators"]:
        assert set(item) == {"provider", "verdict", "threat_type", "reference"}


def test_collect_still_returns_a_dict():
    record = collect(_LOGIN, _ASSESSMENT, [_phishing_source()])

    assert isinstance(record, dict)
    assert record["target"] == _LOGIN


def test_collect_preserves_success_record():
    source = _phishing_source()
    record = collect(_LOGIN, _ASSESSMENT, [source])

    _assert_collection_contract(record)
    assert record["collection_status"] == "success"
    assert record["error"] is None
    assert record["sources"] == ["openphish"]
    assert record["raw_data"] == {
        "indicators": [source.result.indicator()],
        "blacklist_matches": ["openphish"],
        "phishing_indicators": [_LOGIN],
        "malware_indicators": [],
    }


def test_collect_preserves_partial_record_and_error():
    failed = _tracked_provider("virustotal", error=ProviderError("timeout"))
    record = collect(_LOGIN, _ASSESSMENT, [_phishing_source(), failed])

    _assert_collection_contract(record)
    assert record["collection_status"] == "partial"
    assert record["sources"] == ["openphish"]
    assert record["error"] == "virustotal: timeout"
    assert record["raw_data"]["phishing_indicators"] == [_LOGIN]


def test_collect_preserves_failed_record():
    from common.envelope import empty_raw_data

    failed = _tracked_provider("virustotal", error=ProviderError("timeout"))
    record = collect(_LOGIN, _ASSESSMENT, [failed])

    _assert_collection_contract(record)
    assert record["collection_status"] == "failed"
    assert record["sources"] == []
    assert record["error"] == "virustotal: timeout"
    assert record["raw_data"] == empty_raw_data("reputation")


def test_collect_preserves_invalid_target_handling():
    from common.envelope import empty_raw_data

    source = _phishing_source()
    record = collect("  http://localhost  ", _ASSESSMENT, [source])

    source.lookup.assert_not_called()
    _assert_collection_contract(record)
    assert record["collection_status"] == "failed"
    assert record["target"] == "http://localhost"
    assert record["sources"] == []
    assert record["raw_data"] == empty_raw_data("reputation")
    assert record["error"].startswith("geçersiz hedef:")


def test_collect_does_not_build_evidence(context_spy):
    record = collect(_LOGIN, _ASSESSMENT, [_phishing_source()])

    assert record["collection_status"] == "success"
    context_spy.assert_not_called()


def test_evidence_collection_looks_up_target_once(evidence_collector):
    from modules.reputation.targets import parse_target

    source = _phishing_source()
    evidence_collector(_LOGIN, _ASSESSMENT, [source])

    source.lookup.assert_called_once_with(parse_target(_LOGIN))


def test_evidence_collection_calls_each_provider_once(evidence_collector):
    sources = [_phishing_source(), _tracked_provider("virustotal")]
    record, context = evidence_collector(_LOGIN, _ASSESSMENT, sources)

    for source in sources:
        source.lookup.assert_called_once()
    assert record["sources"] == ["openphish", "virustotal"]
    assert [item.provider for item in context.providers] == record["sources"]


def test_unsupported_target_skips_provider_before_configuration(evidence_collector):
    from unittest.mock import Mock

    skipped = _tracked_provider("abuseipdb")
    skipped.supports = Mock(return_value=False)
    skipped.requires_key = True
    skipped.api_key = ""
    record, context = evidence_collector(
        _LOGIN, _ASSESSMENT, [skipped, _phishing_source()]
    )

    skipped.lookup.assert_not_called()
    assert record["collection_status"] == "success"
    assert record["error"] is None
    assert record["sources"] == ["openphish"]
    assert [item.provider for item in context.providers] == ["openphish"]


def test_unconfigured_provider_is_not_queried(evidence_collector):
    skipped = _tracked_provider("virustotal")
    skipped.requires_key = True
    skipped.api_key = ""
    record, context = evidence_collector(
        _LOGIN, _ASSESSMENT, [_phishing_source(), skipped]
    )

    skipped.lookup.assert_not_called()
    assert record["collection_status"] == "partial"
    assert record["error"] == "virustotal: API anahtarı tanımlı değil"
    assert record["sources"] == ["openphish"]
    assert context.provenance_status == "complete"


def test_not_applicable_does_not_make_collection_partial(evidence_collector):
    from modules.reputation.providers import NotApplicable

    skipped = _tracked_provider("abuseipdb", error=NotApplicable())
    record, context = evidence_collector(
        _LOGIN, _ASSESSMENT, [skipped, _phishing_source()]
    )

    skipped.lookup.assert_called_once()
    assert record["collection_status"] == "success"
    assert record["error"] is None
    assert record["sources"] == ["openphish"]
    assert [item.provider for item in context.providers] == ["openphish"]


def test_invalid_target_skips_all_lookups_and_returns_context(evidence_collector):
    sources = [_phishing_source(), _tracked_provider("virustotal")]
    record, context = evidence_collector("   ", _ASSESSMENT, sources)

    for source in sources:
        source.lookup.assert_not_called()
    _assert_collection_contract(record)
    assert record["collection_status"] == context.collection_status == "failed"
    assert record["target"] == context.entity == "(boş)"
    assert record["error"].startswith("geçersiz hedef:")
    assert context.provenance_status == "unavailable"
    assert context.providers == ()


def test_evidence_collection_uses_shared_collector_once(
    evidence_collector, monkeypatch
):
    from unittest.mock import Mock

    from modules.reputation import collector

    once = Mock(wraps=collector._collect_once)
    monkeypatch.setattr(collector, "_collect_once", once)
    sources = [_phishing_source()]

    evidence_collector(_LOGIN, _ASSESSMENT, sources)
    once.assert_called_once()

    once.reset_mock()
    collect(_LOGIN, _ASSESSMENT, sources)
    once.assert_called_once()


def test_context_built_once_from_finalized_record(evidence_collector, context_spy):
    record, _ = evidence_collector(_LOGIN, _ASSESSMENT, [_phishing_source()])

    context_spy.assert_called_once()
    args, kwargs = context_spy.call_args
    envelope = args[0] if args else kwargs["envelope"]
    assert isinstance(envelope, CollectionEnvelope)
    assert {"collection_id", "collected_at"} <= envelope.model_fields_set
    assert envelope.model_dump() == record


def test_builder_receives_original_successful_results(evidence_collector, context_spy):
    first = _phishing_source()
    failed = _tracked_provider("urlhaus", error=ProviderError("timeout"))
    last = _tracked_provider("virustotal")
    before = deepcopy((first.result, last.result))

    evidence_collector(_LOGIN, _ASSESSMENT, [first, failed, last])

    context_spy.assert_called_once()
    args, kwargs = context_spy.call_args
    results = args[1] if len(args) > 1 else kwargs["results"]
    assert len(results) == 2
    assert results[0] is first.result
    assert results[1] is last.result
    assert tuple(results) == before


def test_builder_error_does_not_trigger_another_lookup(evidence_collector, context_spy):
    source = _phishing_source()
    context_spy.side_effect = RuntimeError("builder failure")

    with pytest.raises(RuntimeError, match="builder failure"):
        evidence_collector(_LOGIN, _ASSESSMENT, [source])

    context_spy.assert_called_once()
    source.lookup.assert_called_once()


def test_separate_collections_do_not_share_results(evidence_collector):
    source = _tracked_provider("virustotal", "harmless")
    first_record, first = evidence_collector(_LOGIN, _ASSESSMENT, [source])
    source.result = ProviderResult("virustotal", "malicious")
    second_record, second = evidence_collector(_LOGIN, _ASSESSMENT, [source])

    assert source.lookup.call_count == 2
    assert first_record["collection_id"] != second_record["collection_id"]
    assert first.collection_id != second.collection_id
    assert first.providers[0].verdict == "harmless"
    assert second.providers[0].verdict == "malicious"


@pytest.fixture
def evidence_pair(evidence_collector):
    from modules.reputation.evidence.models import ReputationEvidenceContext

    pair = evidence_collector(_LOGIN, _ASSESSMENT, [_phishing_source()])
    assert isinstance(pair, tuple)
    record, context = pair
    assert isinstance(record, dict)
    assert isinstance(context, ReputationEvidenceContext)
    return pair


def test_evidence_pair_preserves_assessment_id(evidence_pair):
    record, context = evidence_pair
    assert record["assessment_id"] == _ASSESSMENT
    assert context.assessment_id == uuid.UUID(_ASSESSMENT)


def test_evidence_pair_shares_collection_id(evidence_pair):
    record, context = evidence_pair
    assert context.collection_id == uuid.UUID(record["collection_id"])
    assert context.collection_id != context.assessment_id


def test_evidence_pair_shares_collection_time(evidence_pair):
    from datetime import datetime, timedelta

    record, context = evidence_pair
    instant = datetime.fromisoformat(record["collected_at"].replace("Z", "+00:00"))
    assert context.observed_at == instant
    assert context.observed_at.utcoffset() == timedelta(0)


def test_evidence_pair_preserves_original_url(evidence_pair):
    record, context = evidence_pair
    assert record["target"] == context.entity == _LOGIN


def test_evidence_is_kept_outside_shared_json(evidence_pair):
    import json

    record, context = evidence_pair
    restored = json.loads(json.dumps(record))

    _assert_collection_contract(restored)
    assert restored == record
    assert restored["raw_data"]["phishing_indicators"] == [_LOGIN]
    assert context.providers[0].observations


@pytest.mark.parametrize(
    "case, status, provenance",
    [
        ("multiple", "success", "complete"),
        ("provider-error", "partial", "complete"),
        ("all-failed", "failed", "unavailable"),
        ("empty", "failed", "unavailable"),
        ("unknown", "success", "complete"),
        ("mapping-gap", "success", "partial"),
        ("both-gaps", "partial", "partial"),
    ],
)
def test_collection_and_provenance_statuses(
    evidence_collector, case, status, provenance
):
    sources = []
    if case in {"multiple", "provider-error", "mapping-gap", "both-gaps"}:
        source = _phishing_source()
        if case in {"mapping-gap", "both-gaps"}:
            source.result.malware_indicators = ["unmapped"]
        sources.append(source)
    if case in {"multiple", "unknown"}:
        sources.append(_tracked_provider("virustotal", "unknown"))
    if case in {"provider-error", "all-failed", "both-gaps"}:
        sources.append(_tracked_provider("urlhaus", error=ProviderError("timeout")))

    record, context = evidence_collector(_LOGIN, _ASSESSMENT, sources)

    _assert_collection_contract(record)
    for source in sources:
        source.lookup.assert_called_once()
    expected = [source.name for source in sources if source.error is None]
    assert record["sources"] == expected
    assert [item.provider for item in context.providers] == expected
    assert record["collection_status"] == context.collection_status == status
    assert context.provenance_status == provenance
    assert context.collection_id == uuid.UUID(record["collection_id"])
    if case in {"provider-error", "all-failed", "both-gaps"}:
        assert record["error"] == "urlhaus: timeout"
    else:
        assert record["error"] is None
    if status == "failed":
        assert context.providers == ()
        assert not any(record["raw_data"].values())
    if case == "unknown":
        assert context.providers[0].verdict == "unknown"
        assert context.providers[0].observations == ()
    if case in {"mapping-gap", "both-gaps"}:
        assert record["raw_data"]["malware_indicators"] == ["unmapped"]
        assert [obs.value for obs in context.providers[0].observations] == [
            "openphish",
            _LOGIN,
        ]


def test_merged_url_retains_both_evidence_sources(evidence_collector):
    vt = _tracked_provider("virustotal", "malicious", phishing_indicators=[_LOGIN])
    record, context = evidence_collector(_LOGIN, _ASSESSMENT, [_phishing_source(), vt])

    assert record["raw_data"]["phishing_indicators"] == [_LOGIN]
    assert context.provenance_status == "complete"
    assert [
        (item.provider, obs.provider, obs.value_type, obs.value)
        for item in context.providers
        for obs in item.observations
        if obs.indicator_category == "phishing"
    ] == [
        ("openphish", "openphish", "url", _LOGIN),
        ("virustotal", "virustotal", "target", _LOGIN),
    ]


def test_evidence_collection_rejects_conflicting_results(evidence_collector):
    sources = [
        _tracked_provider("virustotal", "harmless"),
        _tracked_provider("virustotal", "malicious"),
    ]

    with pytest.raises(ValueError):
        evidence_collector(_LOGIN, _ASSESSMENT, sources)


def test_unexpected_lookup_error_preserves_other_evidence(evidence_collector):
    failed = _tracked_provider("virustotal", error=KeyError("bad response"))
    record, context = evidence_collector(
        _LOGIN, _ASSESSMENT, [failed, _phishing_source()]
    )

    failed.lookup.assert_called_once()
    assert record["error"] == "virustotal: beklenmeyen hata (KeyError)"
    assert record["collection_status"] == context.collection_status == "partial"
    assert record["sources"] == ["openphish"]
    assert context.provenance_status == "complete"
    assert [item.provider for item in context.providers] == ["openphish"]


def test_evidence_collection_propagates_builder_validation_error(
    evidence_collector, context_spy
):
    from pydantic import ValidationError

    from modules.reputation.evidence.models import ProviderEvidence

    with pytest.raises(ValidationError) as invalid:
        ProviderEvidence.model_validate({"provider": "openphish", "verdict": "invalid"})
    context_spy.side_effect = invalid.value

    with pytest.raises(ValidationError) as raised:
        evidence_collector(_LOGIN, _ASSESSMENT, [_phishing_source()])

    assert raised.value is invalid.value
    context_spy.assert_called_once()


@pytest.mark.parametrize("status", ["success", "partial", "failed"])
def test_evidence_record_works_with_analyzer_and_snapshot(evidence_collector, status):
    sources = []
    if status != "failed":
        sources.append(_phishing_source())
    if status != "success":
        sources.append(_tracked_provider("urlhaus", error=ProviderError("timeout")))
    record, context = evidence_collector(_LOGIN, _ASSESSMENT, sources)
    before = deepcopy(record), context.model_copy(deep=True)

    analysis = analyze_reputation(record)
    snapshot = snapshot_from_record(record)

    assert (record, context) == before
    assert record["collection_status"] == status
    for output in (analysis, snapshot, context):
        assert output.collection_status == status
        assert output.assessment_id == uuid.UUID(_ASSESSMENT)
        assert output.collection_id == uuid.UUID(record["collection_id"])
        assert output.entity == _LOGIN
    assert snapshot.observed_at == context.observed_at
    assert snapshot.provider_verdicts == {
        item.provider: item.verdict for item in context.providers
    }
    expected_code = {
        "success": "REP_PHISHING_DETECTED",
        "partial": "REP_PARTIAL_COLLECTION",
        "failed": "REP_INSUFFICIENT_DATA",
    }[status]
    assert expected_code in {finding.code for finding in analysis.findings}
    for source in sources:
        source.lookup.assert_called_once()
