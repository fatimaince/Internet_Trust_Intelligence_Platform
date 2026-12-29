"""Mevcut collection ve kanıtlardan salt okunur scoring girdisi oluşturma."""

import json
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from importlib import import_module
from unittest.mock import Mock
from uuid import UUID

import pytest
import requests
from pydantic import ValidationError

from common.envelope import CollectionEnvelope
from modules.reputation import cleaner, feature_engineering
from modules.reputation.evidence.builder import build_evidence_context
from modules.reputation.evidence.models import ReputationEvidenceContext
from modules.reputation.providers import (
    AbuseIPDBProvider, OpenPhishProvider, OTXProvider, ProviderResult,
    URLhausProvider, VirusTotalProvider,
)


TARGET = "https://example.test/Path/Case"
REFERENCE = "https://report.test/AbC"


@pytest.fixture(autouse=True)
def prevent_provider_queries(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Scoring sırasında provider sorgusu veya HTTP isteği yapıldı")

    for provider in (
        AbuseIPDBProvider, OpenPhishProvider, OTXProvider, URLhausProvider,
        VirusTotalProvider,
    ):
        monkeypatch.setattr(provider, "lookup", forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setattr(requests.Session, "send", forbidden)


@pytest.fixture
def record():
    return {
        "schema_version": "1.0",
        "assessment_id": "a0000000-0000-4000-8000-000000000001",
        "collection_id": "c0000000-0000-4000-8000-000000000002",
        "module": "reputation",
        "target": TARGET,
        "sources": ["virustotal"],
        "collected_at": "2026-12-04T09:15:00Z",
        "collection_status": "success",
        "raw_data": {
            "indicators": [{
                "provider": " VirusTotal ",
                "verdict": "malicious",
                "threat_type": " Malware ",
                "reference": f" {REFERENCE} ",
            }],
            "blacklist_matches": [],
            "phishing_indicators": [],
            "malware_indicators": [TARGET],
        },
        "normalized_data": None,
        "analysis_result": None,
        "error": None,
    }


def evidence_for(record, **changes):
    result = ProviderResult(**{
        "provider": "virustotal",
        "verdict": "malicious",
        "threat_type": "malware",
        "reference": REFERENCE,
        "malware_indicators": [TARGET],
        **changes,
    })
    return build_evidence_context(CollectionEnvelope.model_validate(record), [result])


def build(record, **options):
    from modules.reputation.scoring.context import build_scoring_context

    return build_scoring_context(record, **options)


def test_legacy_record_preserves_identity_without_inventing_coverage(record):
    context = build(record)
    from modules.reputation.scoring.models import ReputationScoringContext

    assert isinstance(context, ReputationScoringContext)
    assert context.assessment_id == UUID(record["assessment_id"])
    assert context.collection_id == UUID(record["collection_id"])
    assert context.entity == TARGET
    assert context.collection_status == "success"
    assert context.observed_at == datetime(2026, 12, 4, 9, 15, tzinfo=timezone.utc)
    assert context.observed_at.utcoffset() == timedelta(0)
    assert context.sources == ("virustotal",)
    assert context.expected_providers is None
    assert context.evidence_context is None
    assert context.provider_verdicts == {"virustotal": "malicious"}
    assert context.malware_indicators == {TARGET}


@pytest.mark.parametrize("field", ["assessment_id", "collection_id", "collected_at"])
def test_missing_original_metadata_cannot_be_generated(record, field):
    del record[field]
    with pytest.raises(ValueError):
        build(record)


@pytest.mark.parametrize("field, value", [
    ("module", "domain"),
    ("assessment_id", "bad-id"),
    ("collection_id", "bad-id"),
    ("collected_at", "2026-12-04T09:15:00"),
    ("collected_at", "invalid"),
    ("target", "  "),
    ("collection_status", "pending"),
    ("raw_data", {"indicators": [{"verdict": "not-a-verdict"}]}),
])
def test_invalid_collection_is_rejected(record, field, value):
    record[field] = value
    with pytest.raises(ValueError):
        build(record)


def test_partial_collection_can_have_complete_evidence_for_returned_sources(record):
    record["collection_status"] = "partial"
    evidence = evidence_for(record)
    expected = [" VirusTotal ", "URLHaus", "virustotal"]
    context = build(record, evidence_context=evidence, expected_providers=expected)

    assert context.collection_status == "partial"
    assert context.expected_providers == ("virustotal", "urlhaus")
    assert context.evidence_context == evidence
    assert context.evidence_context.provenance_status == "complete"
    assert context.features["malicious_count"] == 1
    assert context.features["provider_count"] == 1


def test_failed_collection_ignores_residual_signals(record):
    record["collection_status"] = "failed"
    record["raw_data"]["blacklist_matches"] = ["stale"]
    record["raw_data"]["phishing_indicators"] = [TARGET]
    context = build(record, evidence_context=evidence_for(record))

    assert context.collection_status == "failed"
    assert not context.provider_verdicts
    assert not context.blacklist_matches
    assert not context.phishing_indicators
    assert not context.malware_indicators
    assert context.features == feature_engineering.extract_reputation_features({})
    assert context.evidence_context.provenance_status == "unavailable"


def test_empty_legacy_data_has_no_implicit_harmless_verdict(record):
    record["sources"] = []
    record["raw_data"] = {}
    context = build(record, expected_providers=None, evidence_context=None)
    assert not context.provider_verdicts
    assert context.features["provider_count"] == 0
    assert context.features["harmless_count"] == 0
    assert context.features["malicious_ratio"] is None


def test_missing_and_unknown_verdicts_are_not_harmless(record):
    record["sources"] = ["virustotal", "urlhaus"]
    record["raw_data"] = {"indicators": [
        {"provider": "virustotal", "verdict": "unknown"},
        {"provider": " URLHaus ", "verdict": None},
        {"provider": "  ", "verdict": "harmless"},
    ]}
    context = build(record)
    assert context.provider_verdicts == {"virustotal": "unknown", "urlhaus": "unknown"}
    assert context.features["unknown_count"] == 2
    assert context.features["harmless_count"] == 0
    assert context.features["suspicious_ratio"] is None


def watch_preprocessing(monkeypatch):
    """Doğrudan ve modül üzerinden yapılan importlarda gerçek işlevleri izle."""
    context = import_module("modules.reputation.scoring.context")

    spies = []
    for original in (
        cleaner.clean_reputation_raw_data,
        feature_engineering.extract_features_from_cleaned,
    ):
        spy = Mock(wraps=original)
        for module in (cleaner, feature_engineering, context):
            for name, value in vars(module).items():
                if value is original:
                    monkeypatch.setattr(module, name, spy)
        spies.append(spy)
    return spies


def test_reuses_cleaner_and_features_for_normalized_duplicates(record, monkeypatch):
    raw = record["raw_data"]
    raw["indicators"].append({
        "provider": "VIRUSTOTAL", "verdict": "malicious",
        "threat_type": "malware", "reference": REFERENCE,
    })
    raw["blacklist_matches"] = [" List ", "list"]
    raw["phishing_indicators"] = [" Example ", "Example", "example"]
    expected = feature_engineering.extract_reputation_features(raw)
    clean, extract = watch_preprocessing(monkeypatch)
    context = build(record)

    clean.assert_called_once()
    extract.assert_called_once()
    assert context.features == expected
    assert context.features["provider_count"] == 1
    assert context.provider_verdicts == {"virustotal": "malicious"}
    assert context.blacklist_matches == {"list"}
    assert context.phishing_indicators == {"Example", "example"}
    assert context.evidence_context is None


@pytest.mark.parametrize("field, conflict", [
    ("verdict", "harmless"),
    ("threat_type", "phishing"),
    ("reference", REFERENCE.lower()),
])
def test_normalized_provider_conflicts_are_rejected_before_cleaning(
    record, monkeypatch, field, conflict,
):
    indicators = record["raw_data"]["indicators"]
    original = indicators[0]
    # Aradaki eksik metadata ilk değeri silmemeli.
    if field != "verdict":
        indicators.append({**original, "provider": "virustotal", field: None})
    indicators.append({**original, "provider": "VIRUSTOTAL", field: conflict})
    before = deepcopy(record)
    clean, extract = watch_preprocessing(monkeypatch)
    with pytest.raises(ValueError):
        build(record)
    clean.assert_not_called()
    extract.assert_not_called()
    assert record == before


@pytest.mark.parametrize("field, value", [
    ("assessment_id", "b0000000-0000-4000-8000-000000000003"),
    ("collection_id", "d0000000-0000-4000-8000-000000000004"),
    ("entity", TARGET.lower()),
    ("collection_status", "partial"),
    ("observed_at", "2026-12-04T09:15:01Z"),
])
def test_evidence_must_belong_to_the_same_collection(record, field, value):
    data = evidence_for(record).model_dump()
    evidence = ReputationEvidenceContext.model_validate({**data, field: value})
    with pytest.raises(ValueError):
        build(record, evidence_context=evidence)


def test_equivalent_times_and_normalized_metadata_match(record):
    evidence = evidence_for(record)
    record["collected_at"] = "2026-12-04T09:15:00+00:00"
    context = build(record, evidence_context=evidence)
    assert context.observed_at == evidence.observed_at
    assert context.evidence_context == evidence
    assert evidence.provenance_status == "complete"


@pytest.mark.parametrize("field, value", [
    ("verdict", "suspicious"),
    ("threat_type", "phishing"),
    ("reference", REFERENCE.lower()),
])
def test_evidence_disagreement_is_rejected_after_provider_normalization(
    record, field, value,
):
    evidence = evidence_for(record)
    record["raw_data"]["indicators"][0][field] = value
    with pytest.raises(ValueError):
        build(record, evidence_context=evidence)


def test_provider_evidence_requires_a_matching_source(record):
    evidence = evidence_for(record)
    record["sources"] = ["urlhaus"]
    with pytest.raises(ValueError):
        build(record, evidence_context=evidence)


def test_evidence_observation_must_match_raw_category_and_value(record):
    evidence = evidence_for(record)
    record["raw_data"]["malware_indicators"] = [TARGET.lower()]
    record["raw_data"]["phishing_indicators"] = [TARGET]
    with pytest.raises(ValueError):
        build(record, evidence_context=evidence)


@pytest.mark.parametrize("missing_side", ["record", "evidence"])
def test_missing_metadata_on_one_side_preserves_partial_evidence(record, missing_side):
    if missing_side == "record":
        del record["raw_data"]["indicators"][0]["reference"]
        evidence = evidence_for(record)
    else:
        evidence = evidence_for(record, reference=None)
    assert evidence.provenance_status == "partial"
    context = build(record, evidence_context=evidence)
    assert context.evidence_context == evidence
    assert context.evidence_context.provenance_status == "partial"


def test_unattributed_indicator_does_not_gain_a_provider(record):
    record["raw_data"]["malware_indicators"].append("unattributed")
    evidence = evidence_for(record)
    context = build(record, evidence_context=evidence)
    assert context.malware_indicators == {TARGET, "unattributed"}
    assert context.evidence_context.provenance_status == "partial"
    assert context.evidence_context.providers == evidence.providers
    observations = context.evidence_context.providers[0].observations
    assert [item.value for item in observations] == [TARGET]


def test_missing_provider_evidence_is_not_reconstructed(record):
    record["sources"].append("urlhaus")
    record["raw_data"]["indicators"].append({
        "provider": "urlhaus", "verdict": "unknown",
    })
    evidence = evidence_for(record)
    context = build(record, evidence_context=evidence)
    assert context.provider_verdicts["urlhaus"] == "unknown"
    assert context.evidence_context.provenance_status == "partial"
    assert context.evidence_context.providers == evidence.providers
    assert len(context.evidence_context.providers) == 1


def test_unavailable_evidence_stays_unavailable_for_successful_record(record):
    evidence = build_evidence_context(CollectionEnvelope.model_validate(record), [])
    context = build(record, evidence_context=evidence)
    assert context.evidence_context.provenance_status == "unavailable"
    assert not context.evidence_context.providers
    assert context.features["malicious_count"] == 1


@pytest.mark.parametrize("gap", ["provider", "reference", "observation"])
def test_incomplete_evidence_cannot_keep_an_incorrect_complete_label(record, gap):
    evidence = evidence_for(record)
    # Kayıt ve önceden üretilmiş kanıt artık aynı bilgileri taşımıyor.
    if gap == "provider":
        record["sources"].append("urlhaus")
        record["raw_data"]["indicators"].append({
            "provider": "urlhaus", "verdict": "unknown",
        })
    elif gap == "reference":
        del record["raw_data"]["indicators"][0]["reference"]
    else:
        record["raw_data"]["phishing_indicators"].append("unattributed")
    assert evidence.provenance_status == "complete"
    try:
        context = build(record, evidence_context=evidence)
    except ValueError:
        # Tutarsız girdinin reddedilmesi de güvenli bir sonuçtur.
        assert evidence.provenance_status == "complete"
        return
    assert context.evidence_context.provenance_status == "partial"
    assert context.evidence_context.providers == evidence.providers
    assert evidence.provenance_status == "complete"


@pytest.mark.parametrize("expected", [
    [], [""], ["  "], "virustotal", ["virustotal", True], ["virustotal", None],
    ["urlhaus"],
])
def test_invalid_expected_providers_or_unexpected_source(record, expected):
    with pytest.raises(ValueError):
        build(record, expected_providers=expected)


def test_context_preserves_inputs_and_has_no_shared_mutable_state(record):
    evidence = evidence_for(record)
    expected = [" VirusTotal ", "urlhaus"]
    before = deepcopy(record)
    original_evidence = evidence.model_dump()
    original_expected = expected.copy()
    first = build(record, evidence_context=evidence, expected_providers=expected)
    second = build(record, evidence_context=evidence, expected_providers=expected)

    assert first == second
    assert record == before
    assert evidence.model_dump() == original_evidence
    assert expected == original_expected
    record["sources"].clear()
    record["raw_data"]["indicators"][0]["verdict"] = "harmless"
    record["raw_data"]["malware_indicators"].clear()
    expected.clear()
    assert first.sources == ("virustotal",)
    assert first.provider_verdicts["virustotal"] == "malicious"
    assert first.malware_indicators == {TARGET}
    assert first.expected_providers == ("virustotal", "urlhaus")


def test_context_and_round_trip_protect_nested_data(record):
    context = build(
        record, evidence_context=evidence_for(record), expected_providers=["virustotal"],
    )
    encoded = context.model_dump_json()
    payload = json.loads(encoded)
    assert payload["provider_verdicts"] == {"virustotal": "malicious"}
    assert payload["features"] == dict(context.features)
    restored = type(context).model_validate_json(encoded)
    assert restored == context
    with pytest.raises(ValidationError):
        type(context).model_validate_json(json.dumps({**payload, "unexpected": True}))

    for item in (context, restored):
        with pytest.raises(ValidationError):
            item.entity = "other.test"
        with pytest.raises((TypeError, AttributeError)):
            item.provider_verdicts["virustotal"] = "harmless"
        with pytest.raises((TypeError, AttributeError)):
            item.features["provider_count"] = 99
        with pytest.raises((TypeError, AttributeError)):
            item.malware_indicators.add("new")
        assert item.provider_verdicts["virustotal"] == "malicious"
        assert item.features["provider_count"] == 1
        assert item.malware_indicators == {TARGET}


@pytest.mark.parametrize("expected", [None, ["urlhaus", "virustotal"]])
def test_declared_sources_must_cover_raw_providers_even_without_evidence(record, expected):
    record["sources"] = ["urlhaus"]
    with pytest.raises(ValueError):
        build(record, expected_providers=expected)


def test_sources_are_normalized_before_checking_raw_providers(record):
    record["sources"] = [" VIRUSTOTAL ", "virustotal"]
    context = build(record)
    assert context.sources == ("virustotal",)
    assert context.provider_verdicts == {"virustotal": "malicious"}


@pytest.mark.parametrize("omit", [True, False], ids=["missing", "empty"])
def test_legacy_sources_do_not_invent_attribution_or_coverage(record, omit):
    if omit:
        del record["sources"]
    else:
        record["sources"] = []
    context = build(record)
    assert context.sources == ()
    assert context.provider_verdicts == {"virustotal": "malicious"}
    assert context.evidence_context is None
    assert context.expected_providers is None


def test_extra_source_does_not_create_a_provider_verdict(record):
    record["sources"].append("urlhaus")
    context = build(record)
    assert context.sources == ("virustotal", "urlhaus")
    assert context.provider_verdicts == {"virustotal": "malicious"}
    assert context.features["provider_count"] == 1
    assert context.expected_providers is None
