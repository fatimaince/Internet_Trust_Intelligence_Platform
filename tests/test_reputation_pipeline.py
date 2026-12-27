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

    providers = [
        FakeProvider(
            "virustotal",
            ProviderResult(
                provider="virustotal",
                verdict="malicious",
                threat_type="phishing",
                phishing_indicators=["fake_login"],
            ),
        ),
        FakeProvider(
            "openphish",
            ProviderResult(
                provider="openphish",
                verdict="malicious",
                blacklist_matches=["openphish"],
            ),
        ),
    ]

    record = collect(
        "example.com",
        assessment_id,
        providers,
    )

    original = deepcopy(record)

    analysis = analyze_reputation(record)

    assert isinstance(analysis, ReputationAnalysis)
    assert analysis.collection_status == "success"
    assert analysis.entity == "example.com"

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