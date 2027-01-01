"""Reputation snapshot modeli için birim testleri."""

from copy import deepcopy
from datetime import datetime, timedelta
from uuid import UUID, uuid4

import pytest

from common.envelope import CollectionEnvelope

from modules.reputation.anomaly.snapshot import (
    ReputationSnapshot,
    snapshot_from_record,
)
from modules.reputation.evidence.builder import build_evidence_context
from modules.reputation.providers import ProviderResult


URL = "https://example.com/login"


def verified_snapshot(phishing=(URL,)):
    """Göstergeleri tam hedefle eşleşen, kaynağı doğrulanmış snapshot."""
    results = [
        ProviderResult("openphish", "malicious", phishing_indicators=list(phishing)),
        ProviderResult(
            "urlhaus", "malicious", blacklist_matches=["urlhaus"],
            malware_indicators=[URL], url_metadata={URL: ("online", None)},
        ),
    ]
    envelope = CollectionEnvelope(
        assessment_id=str(uuid4()),
        collection_id=str(uuid4()),
        collected_at="2026-12-10T08:00:00Z",
        module="reputation",
        target=URL,
        sources=[r.provider for r in results],
        collection_status="success",
        raw_data={
            "indicators": [r.indicator() for r in results],
            "blacklist_matches": ["urlhaus"],
            "phishing_indicators": list(phishing),
            "malware_indicators": [URL],
        },
    )
    return snapshot_from_record(
        envelope.model_dump(),
        evidence_context=build_evidence_context(envelope, results),
    )


@pytest.fixture
def record():
    return CollectionEnvelope(
        assessment_id=str(uuid4()),
        module="reputation",
        target="example.com",
        sources=[
            "virustotal",
            "openphish",
            "alienvault_otx",
        ],
        collection_status="success",
        raw_data={
            "indicators": [
                {
                    "provider": "virustotal",
                    "verdict": "malicious",
                },
                {
                    "provider": "openphish",
                    "verdict": "unknown",
                },
                {
                    "provider": "alienvault_otx",
                    "verdict": "harmless",
                },
            ],
            "blacklist_matches": ["urlhaus"],
            "phishing_indicators": ["fake_login"],
            "malware_indicators": ["trojan"],
        },
    ).model_dump()


def test_snapshot_returns_correct_model(record):
    snapshot = snapshot_from_record(record)

    assert isinstance(snapshot, ReputationSnapshot)


def test_snapshot_preserves_assessment_id(record):
    snapshot = snapshot_from_record(record)

    assert snapshot.assessment_id == UUID(
        record["assessment_id"]
    )


def test_snapshot_preserves_collection_id(record):
    snapshot = snapshot_from_record(record)

    assert snapshot.collection_id == UUID(
        record["collection_id"]
    )


def test_snapshot_preserves_entity(record):
    snapshot = snapshot_from_record(record)

    assert snapshot.entity == "example.com"


def test_snapshot_domain_target(record):
    snapshot = snapshot_from_record(record)

    assert snapshot.target_type == "domain"


def test_snapshot_url_target(record):
    record["target"] = "https://example.com/login"

    snapshot = snapshot_from_record(record)

    assert snapshot.target_type == "url"
    assert snapshot.entity == "https://example.com/login"


def test_snapshot_ip_target(record):
    record["target"] = "8.8.8.8"

    snapshot = snapshot_from_record(record)

    assert snapshot.target_type == "ip"
    assert snapshot.entity == "8.8.8.8"


def test_snapshot_preserves_collection_status(record):
    snapshot = snapshot_from_record(record)

    assert snapshot.collection_status == "success"


def test_snapshot_preserves_collection_time(record):
    snapshot = snapshot_from_record(record)

    expected_time = datetime.fromisoformat(
        record["collected_at"].replace("Z", "+00:00")
    )

    assert snapshot.observed_at == expected_time


def test_snapshot_uses_utc(record):
    snapshot = snapshot_from_record(record)

    assert snapshot.observed_at.utcoffset() == timedelta(0)


def test_snapshot_provider_verdicts(record):
    snapshot = snapshot_from_record(record)

    assert snapshot.provider_verdicts == {
        "virustotal": "malicious",
        "openphish": "unknown",
        "alienvault_otx": "harmless",
    }


def test_snapshot_blacklist_matches():
    snapshot = verified_snapshot()

    assert "urlhaus" in snapshot.blacklist_matches


def test_snapshot_phishing_indicators():
    snapshot = verified_snapshot()

    assert URL in snapshot.phishing_indicators


def test_snapshot_malware_indicators():
    snapshot = verified_snapshot()

    assert URL in snapshot.malware_indicators


def test_snapshot_excludes_unattributed_raw_labels(record):
    snapshot = snapshot_from_record(record)

    assert snapshot.scope_version == "raw-v2"
    assert snapshot.blacklist_matches == frozenset()
    assert snapshot.phishing_indicators == frozenset()
    assert snapshot.malware_indicators == frozenset()


def test_snapshot_removes_duplicate_indicators():
    snapshot = verified_snapshot(phishing=[URL, URL, URL])

    assert snapshot.phishing_indicators == frozenset({URL})


def test_snapshot_normalizes_provider_names(record):
    record["raw_data"]["indicators"][0]["provider"] = (
        " VirusTotal "
    )

    snapshot = snapshot_from_record(record)

    assert "virustotal" in snapshot.provider_verdicts


def test_snapshot_preserves_unknown_verdict(record):
    snapshot = snapshot_from_record(record)

    assert snapshot.provider_verdicts["openphish"] == "unknown"


def test_snapshot_rejects_wrong_module(record):
    record["module"] = "domain"

    with pytest.raises(ValueError):
        snapshot_from_record(record)


def test_snapshot_rejects_invalid_collection_id(record):
    record["collection_id"] = "invalid-id"

    with pytest.raises(ValueError):
        snapshot_from_record(record)


def test_snapshot_rejects_missing_collection_id(record):
    record.pop("collection_id")

    with pytest.raises(ValueError):
        snapshot_from_record(record)


def test_snapshot_rejects_missing_collection_time(record):
    record.pop("collected_at")

    with pytest.raises(ValueError):
        snapshot_from_record(record)


def test_snapshot_partial_collection(record):
    record["collection_status"] = "partial"
    record["error"] = "One provider failed."

    snapshot = snapshot_from_record(record)

    assert snapshot.collection_status == "partial"


def test_snapshot_does_not_modify_record(record):
    original = deepcopy(record)

    snapshot_from_record(record)

    assert record == original


def test_snapshot_json_round_trip(record):
    snapshot = snapshot_from_record(record)

    serialized = snapshot.model_dump_json()

    restored = ReputationSnapshot.model_validate_json(
        serialized
    )

    assert restored == snapshot

def test_snapshot_ignores_missing_provider(record):
    record["raw_data"]["indicators"].append({
        "provider": None,
        "verdict": "malicious",
    })

    snapshot = snapshot_from_record(record)

    assert None not in snapshot.provider_verdicts
    assert len(snapshot.provider_verdicts) == 3


def test_snapshot_missing_verdict_becomes_unknown(record):
    record["raw_data"]["indicators"].append({
        "provider": "urlhaus",
        "verdict": None,
    })

    snapshot = snapshot_from_record(record)

    assert snapshot.provider_verdicts["urlhaus"] == "unknown"


def test_snapshot_duplicate_provider_is_ignored(record):
    record["raw_data"]["indicators"].append({
        "provider": "virustotal",
        "verdict": "malicious",
    })

    snapshot = snapshot_from_record(record)

    assert len(snapshot.provider_verdicts) == 3
    assert snapshot.provider_verdicts["virustotal"] == "malicious"


def test_snapshot_conflicting_verdicts_are_rejected(record):
    record["raw_data"]["indicators"].append({
        "provider": "virustotal",
        "verdict": "harmless",
    })

    with pytest.raises(ValueError, match="Conflicting verdicts"):
        snapshot_from_record(record)


def test_failed_snapshot_discards_indicators(record):
    record["collection_status"] = "failed"
    record["error"] = "All providers failed."

    snapshot = snapshot_from_record(record)

    assert snapshot.collection_status == "failed"
    assert snapshot.provider_verdicts == {}
    assert snapshot.blacklist_matches == frozenset()
    assert snapshot.phishing_indicators == frozenset()
    assert snapshot.malware_indicators == frozenset()


def test_snapshot_entity_is_immutable(record):
    snapshot = snapshot_from_record(record)

    with pytest.raises(ValueError):
        snapshot.entity = "different.com"


def test_snapshot_provider_verdicts_are_immutable(record):
    snapshot = snapshot_from_record(record)

    with pytest.raises(TypeError):
        snapshot.provider_verdicts["virustotal"] = "harmless"