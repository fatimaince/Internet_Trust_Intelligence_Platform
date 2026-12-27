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