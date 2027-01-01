"""ProviderResult göstergelerinin kaynak ve anlam bilgisiyle dönüştürülmesi."""

from copy import deepcopy

import pytest

from modules.reputation.evidence.builder import build_observations, build_provider_evidence
from modules.reputation.evidence.models import EvidenceObservation
from modules.reputation.providers.base import ProviderResult


LOGIN = "https://example.com/Login"
DOWNLOAD = "https://example.com/Download"


def assert_observations(result, provider, *expected):
    observations = build_observations(result)

    assert isinstance(observations, tuple)
    assert all(isinstance(item, EvidenceObservation) for item in observations)
    assert all(item.provider == provider for item in observations)
    assert tuple(
        (item.indicator_category, item.value_type, item.value)
        for item in observations
    ) == expected


@pytest.mark.parametrize(
    "provider, field, value, category, value_type",
    [
        ("urlhaus", "blacklist_matches", "urlhaus", "blacklist", "blacklist_name"),
        ("urlhaus", "blacklist_matches", "external", "blacklist", "blacklist_name"),
        ("urlhaus", "malware_indicators", DOWNLOAD, "malware", "url"),
        ("virustotal", "phishing_indicators", LOGIN, "phishing", "target"),
        ("virustotal", "malware_indicators", "example.com", "malware", "target"),
        ("virustotal", "malware_indicators", "192.0.2.1", "malware", "target"),
        ("alienvault_otx", "phishing_indicators", LOGIN, "phishing", "pulse_name"),
        ("alienvault_otx", "malware_indicators", "FamilyA", "malware", "malware_family"),
        ("abuseipdb", "blacklist_matches", "abuseipdb", "blacklist", "provider_match"),
        ("openphish", "blacklist_matches", "openphish", "blacklist", "blacklist_name"),
        ("openphish", "phishing_indicators", LOGIN, "phishing", "url"),
    ],
)
def test_provider_indicator_mapping(provider, field, value, category, value_type):
    result = ProviderResult(provider=provider, **{field: [value]})

    assert_observations(result, provider, (category, value_type, value))


def test_provider_is_normalized_before_mapping():
    result = ProviderResult(provider="  OpenPhish\t", phishing_indicators=[LOGIN])

    assert_observations(result, "openphish", ("phishing", "url", LOGIN))


def test_blacklist_normalization_precedes_deduplication():
    result = ProviderResult(
        provider="urlhaus",
        blacklist_matches=[" Zeta ", "URLhaus", "zeta", " Alpha", " urlhaus "],
        malware_indicators=[DOWNLOAD],
    )

    assert_observations(
        result,
        "urlhaus",
        ("blacklist", "blacklist_name", "zeta"),
        ("blacklist", "blacklist_name", "urlhaus"),
        ("blacklist", "blacklist_name", "alpha"),
        ("malware", "url", DOWNLOAD),
    )


def test_url_path_case_and_first_seen_order_are_preserved():
    lowercase = "https://example.com/login"
    result = ProviderResult(
        provider="openphish",
        blacklist_matches=["openphish"],
        phishing_indicators=[lowercase, LOGIN, lowercase, f" {LOGIN} ", LOGIN],
    )

    assert_observations(
        result,
        "openphish",
        ("blacklist", "blacklist_name", "openphish"),
        ("phishing", "url", lowercase),
        ("phishing", "url", LOGIN),
    )


def test_same_target_in_two_categories_is_preserved():
    result = ProviderResult(
        provider="virustotal",
        phishing_indicators=[LOGIN, LOGIN],
        malware_indicators=[LOGIN, LOGIN],
    )

    assert_observations(
        result,
        "virustotal",
        ("phishing", "target", LOGIN),
        ("malware", "target", LOGIN),
    )


def test_otx_preserves_both_pulse_and_family_despite_single_threat_type():
    result = ProviderResult(
        provider="alienvault_otx",
        verdict="suspicious",
        threat_type="phishing",
        phishing_indicators=[" Campaign A "],
        malware_indicators=[" FamilyX "],
    )

    assert_observations(
        result,
        "alienvault_otx",
        ("phishing", "pulse_name", "Campaign A"),
        ("malware", "malware_family", "FamilyX"),
    )


@pytest.mark.parametrize(
    "verdict", [None, "unknown", "harmless", "suspicious", "malicious"]
)
def test_classification_is_independent_of_verdict(verdict):
    result = ProviderResult(
        provider="virustotal", verdict=verdict, phishing_indicators=[LOGIN]
    )

    assert_observations(result, "virustotal", ("phishing", "target", LOGIN))


@pytest.mark.parametrize("provider", ["openphish", "unmapped"])
def test_empty_lists_return_empty_tuple(provider):
    assert build_observations(ProviderResult(provider=provider)) == ()


def test_unknown_provider_with_only_blank_values_needs_no_mapping():
    result = ProviderResult(
        provider="unmapped",
        blacklist_matches=["", " "],
        phishing_indicators=["\t"],
        malware_indicators=["\n  "],
    )

    assert build_observations(result) == ()


def test_blank_values_are_skipped_even_in_unsupported_categories():
    result = ProviderResult(
        provider="openphish",
        blacklist_matches=[" ", "openphish", ""],
        phishing_indicators=["", LOGIN, "\t"],
        malware_indicators=["", "  "],
    )

    assert_observations(
        result,
        "openphish",
        ("blacklist", "blacklist_name", "openphish"),
        ("phishing", "url", LOGIN),
    )


@pytest.mark.parametrize(
    "field, value",
    [
        ("blacklist_matches", "openphish"),
        ("phishing_indicators", LOGIN),
        ("malware_indicators", DOWNLOAD),
    ],
)
def test_unknown_provider_with_nonblank_indicator_raises(field, value):
    result = ProviderResult(provider="unmapped", **{field: [" ", value]})

    with pytest.raises(ValueError):
        build_observations(result)


@pytest.mark.parametrize(
    "provider, field, value",
    [
        ("virustotal", "blacklist_matches", "virustotal"),
        ("urlhaus", "phishing_indicators", LOGIN),
        ("openphish", "malware_indicators", DOWNLOAD),
    ],
)
def test_unsupported_category_for_known_provider_raises(provider, field, value):
    result = ProviderResult(provider=provider, **{field: [value]})

    with pytest.raises(ValueError):
        build_observations(result)


def test_valid_mapping_does_not_hide_an_unsupported_category():
    result = ProviderResult(
        provider="openphish",
        phishing_indicators=[LOGIN],
        malware_indicators=[DOWNLOAD],
    )

    with pytest.raises(ValueError):
        build_observations(result)


def test_result_and_original_lists_are_not_modified():
    result = ProviderResult(
        provider=" OpenPhish ",
        verdict="malicious",
        threat_type="phishing",
        reference="https://example.com/feed",
        blacklist_matches=[" OpenPhish ", "openphish"],
        phishing_indicators=["", LOGIN, LOGIN],
        malware_indicators=[" "],
    )
    before = deepcopy(result)
    blacklist = result.blacklist_matches
    phishing = result.phishing_indicators
    malware = result.malware_indicators

    build_observations(result)

    assert result == before
    assert result.blacklist_matches is blacklist
    assert result.phishing_indicators is phishing
    assert result.malware_indicators is malware


def test_repeated_calls_return_equal_tuples():
    result = ProviderResult(
        provider="urlhaus",
        blacklist_matches=["urlhaus", "external"],
        malware_indicators=[LOGIN, DOWNLOAD, LOGIN],
    )

    first = build_observations(result)
    second = build_observations(result)

    assert isinstance(first, tuple)
    assert isinstance(second, tuple)
    assert len(first) == 4
    assert first == second


@pytest.fixture
def provider_builder():
    """Aşama 2 fonksiyonunu yalnızca bu fonksiyonu kullanan testlerde yükle."""
    from modules.reputation.evidence.builder import build_provider_evidence

    return build_provider_evidence


def test_evidence_normalizes_provider_name(provider_builder):
    result = ProviderResult(provider="  AlienVault_OTX\t", verdict="suspicious")

    assert provider_builder(result).provider == "alienvault_otx"


@pytest.mark.parametrize(
    "verdict", ["malicious", "suspicious", "harmless", "unknown"]
)
def test_evidence_preserves_valid_verdict(provider_builder, verdict):
    result = ProviderResult(provider="virustotal", verdict=verdict)

    assert provider_builder(result).verdict == verdict


def test_evidence_converts_none_to_unknown_without_losing_observations(
    provider_builder,
):
    result = ProviderResult(
        provider="openphish", verdict=None, phishing_indicators=[LOGIN]
    )

    evidence = provider_builder(result)

    assert evidence.verdict == "unknown"
    assert evidence.observations == build_observations(result)
    assert len(evidence.observations) == 1


@pytest.mark.parametrize("verdict", ["invalid", "", "   "])
def test_evidence_rejects_invalid_verdict(provider_builder, verdict):
    result = ProviderResult(provider="virustotal", verdict=verdict)

    with pytest.raises(ValueError):
        provider_builder(result)


@pytest.mark.parametrize("provider", ["", " \t "])
def test_evidence_rejects_empty_provider(provider_builder, provider):
    result = ProviderResult(provider=provider, verdict="unknown")

    with pytest.raises(ValueError):
        provider_builder(result)


@pytest.mark.parametrize(
    "threat_type, reference",
    [
        ("Malware_Download", "https://example.com/Report/AbC?id=XyZ"),
        (None, None),
    ],
)
def test_evidence_preserves_optional_metadata(provider_builder, threat_type, reference):
    result = ProviderResult(
        provider="urlhaus",
        verdict="malicious",
        threat_type=threat_type,
        reference=reference,
        malware_indicators=[DOWNLOAD],
    )

    evidence = provider_builder(result)

    assert evidence.threat_type == threat_type
    assert evidence.reference == reference


def test_evidence_uses_build_observations_result(provider_builder, monkeypatch):
    from unittest.mock import Mock

    from modules.reputation.evidence import builder

    result = ProviderResult(
        provider="openphish", verdict="malicious", phishing_indicators=[LOGIN]
    )
    expected = (
        EvidenceObservation(
            provider="openphish",
            indicator_category="phishing",
            value="https://example.com/FromBuilder",
            value_type="url",
        ),
    )
    observations = Mock(return_value=expected)
    monkeypatch.setattr(builder, "build_observations", observations)

    evidence = provider_builder(result)

    observations.assert_called_once_with(result)
    assert evidence.observations == expected


def test_evidence_keeps_provider_without_indicators(provider_builder):
    from modules.reputation.evidence.models import ProviderEvidence

    result = ProviderResult(provider="abuseipdb", verdict="suspicious")

    evidence = provider_builder(result)

    assert isinstance(evidence, ProviderEvidence)
    assert evidence.provider == "abuseipdb"
    assert evidence.verdict == "suspicious"
    assert evidence.observations == ()


def test_evidence_propagates_unsupported_mapping_error(provider_builder):
    result = ProviderResult(
        provider="openphish",
        verdict="malicious",
        phishing_indicators=[LOGIN],
        malware_indicators=[DOWNLOAD],
    )

    with pytest.raises(ValueError, match="Unsupported evidence mapping"):
        provider_builder(result)


def test_evidence_and_observations_share_normalized_provider(provider_builder):
    result = ProviderResult(
        provider=" OpenPhish ",
        verdict="malicious",
        blacklist_matches=["openphish"],
        phishing_indicators=[LOGIN],
    )

    evidence = provider_builder(result)

    assert evidence.provider == "openphish"
    assert len(evidence.observations) == 2
    assert all(item.provider == evidence.provider for item in evidence.observations)


def test_evidence_does_not_modify_provider_result(provider_builder):
    result = ProviderResult(
        provider=" URLhaus ",
        verdict=None,
        threat_type="malware_download",
        reference="https://example.com/Report",
        blacklist_matches=[" URLhaus ", "urlhaus"],
        malware_indicators=[DOWNLOAD, DOWNLOAD],
    )
    before = deepcopy(result)
    blacklist = result.blacklist_matches
    phishing = result.phishing_indicators
    malware = result.malware_indicators

    provider_builder(result)

    assert result == before
    assert result.blacklist_matches is blacklist
    assert result.phishing_indicators is phishing
    assert result.malware_indicators is malware


def test_evidence_is_deterministic(provider_builder):
    result = ProviderResult(
        provider="virustotal",
        verdict="malicious",
        phishing_indicators=[LOGIN],
        malware_indicators=[DOWNLOAD],
    )

    first = provider_builder(result)
    second = provider_builder(result)

    assert first == second
    assert len(first.observations) == 2


def test_built_evidence_json_round_trip(provider_builder):
    from modules.reputation.evidence.models import ProviderEvidence

    result = ProviderResult(
        provider="alienvault_otx",
        verdict="suspicious",
        threat_type="phishing",
        reference="https://example.com/Pulse",
        phishing_indicators=["Campaign A"],
        malware_indicators=["FamilyX"],
    )
    evidence = provider_builder(result)

    restored = ProviderEvidence.model_validate_json(evidence.model_dump_json())

    assert restored == evidence
    assert isinstance(restored.observations, tuple)
    assert len(restored.observations) == 2
    assert all(isinstance(item, EvidenceObservation) for item in restored.observations)


@pytest.fixture
def context_builder():
    """Aşama 3 henüz yokken önceki testler bağımsız çalışabilsin."""
    from modules.reputation.evidence.builder import build_evidence_context

    return build_evidence_context


def _context_envelope(results=(), **overrides):
    """Collector çıktısının biçimini, sağlayıcı çağrısı yapmadan bellekte oluştur."""
    from common.envelope import CollectionEnvelope

    raw = {"indicators": [item.indicator() for item in results]}
    for field in ("blacklist_matches", "phishing_indicators", "malware_indicators"):
        values = (value for item in results for value in getattr(item, field))
        raw[field] = list(dict.fromkeys(values))

    fields = {
        "assessment_id": "f73538fc-9c0b-40de-8aef-cf78cc20d161",
        "collection_id": "33d4ba38-31f6-49ab-88dc-6f0546560a82",
        "collected_at": "2026-12-01T10:20:30Z",
        "target": LOGIN,
        "module": "reputation",
        "collection_status": "success",
        "sources": [item.provider for item in results],
        "raw_data": raw,
    }
    return CollectionEnvelope.model_validate({**fields, **overrides})


def _on_target(evidence):
    """LOGIN hem hedef hem gösterge. Bağlam yalnızca kapsamı eklemeli."""
    rows = tuple(o.model_copy(update={"scope": "exact_url"}) for o in evidence.observations)
    return evidence.model_copy(update={"observations": rows})


@pytest.fixture
def phish_result():
    return ProviderResult(
        provider="openphish",
        verdict="malicious",
        threat_type="phishing",
        reference="https://example.com/feed",
        phishing_indicators=[LOGIN],
    )


def test_context_preserves_ids_and_original_target(context_builder, phish_result):
    from uuid import UUID

    from modules.reputation.evidence.models import ReputationEvidenceContext

    envelope = _context_envelope([phish_result], target="Example.COM")
    context = context_builder(envelope, [phish_result])

    assert isinstance(context, ReputationEvidenceContext)
    assert context.assessment_id == UUID(envelope.assessment_id)
    assert context.collection_id == UUID(envelope.collection_id)
    assert context.entity == "Example.COM"


@pytest.mark.parametrize("suffix", ["Z", "+00:00"])
def test_context_uses_original_utc_instant(context_builder, phish_result, suffix):
    from datetime import datetime, timedelta, timezone

    envelope = _context_envelope(
        [phish_result], collected_at=f"2025-03-04T05:06:07.123456{suffix}"
    )
    context = context_builder(envelope, [phish_result])

    assert context.observed_at == datetime(
        2025, 3, 4, 5, 6, 7, 123456, tzinfo=timezone.utc
    )
    assert context.observed_at.utcoffset() == timedelta(0)


@pytest.mark.parametrize("missing", ["collection_id", "collected_at"])
def test_context_rejects_implicit_metadata(context_builder, phish_result, missing):
    from common.envelope import CollectionEnvelope

    record = _context_envelope([phish_result]).model_dump()
    del record[missing]
    envelope = CollectionEnvelope.model_validate(record)
    assert missing not in envelope.model_fields_set

    with pytest.raises(ValueError):
        context_builder(envelope, [phish_result])


def test_context_rejects_other_modules(context_builder, phish_result):
    envelope = _context_envelope([phish_result], module="domain")

    with pytest.raises(ValueError):
        context_builder(envelope, [phish_result])


def test_failed_context_still_preserves_metadata(context_builder):
    from datetime import datetime, timezone
    from uuid import UUID

    envelope = _context_envelope(collection_status="failed", target="(boş)")
    context = context_builder(envelope, ())

    assert context.assessment_id == UUID(envelope.assessment_id)
    assert context.collection_id == UUID(envelope.collection_id)
    assert context.entity == envelope.target
    assert context.observed_at == datetime(
        2026, 12, 1, 10, 20, 30, tzinfo=timezone.utc
    )


def test_context_uses_provider_builder(context_builder, phish_result, monkeypatch):
    from unittest.mock import Mock

    from modules.reputation.evidence import builder

    envelope = _context_envelope([phish_result])
    expected = _on_target(builder.build_provider_evidence(phish_result))
    spy = Mock(wraps=builder.build_provider_evidence)
    monkeypatch.setattr(builder, "build_provider_evidence", spy)

    context = context_builder(envelope, [phish_result])

    spy.assert_called_once_with(phish_result)
    assert context.providers == (expected,)


@pytest.mark.parametrize("sequence", [list, tuple])
def test_context_keeps_provider_order_beyond_fifty_indicators(
    context_builder, sequence,
):
    target = "example.com"
    urls = [f"https://example.com/page/{i}" for i in range(50)]
    results = sequence(
        [
            ProviderResult(
                provider="virustotal", verdict="malicious", phishing_indicators=[target]
            ),
            ProviderResult(
                provider="openphish", verdict="malicious", phishing_indicators=urls
            ),
        ]
    )
    envelope = _context_envelope(results, target=target)

    context = context_builder(envelope, results)

    assert context.provenance_status == "complete"
    assert [p.provider for p in context.providers] == ["virustotal", "openphish"]
    values = [o.value for p in context.providers for o in p.observations]
    assert values == [target, *urls]


def test_context_preserves_both_sources_of_shared_value(context_builder, phish_result):
    results = [
        phish_result,
        ProviderResult(
            provider="virustotal", verdict="malicious", phishing_indicators=[LOGIN]
        ),
    ]
    envelope = _context_envelope(results)
    assert envelope.raw_data["phishing_indicators"] == [LOGIN]

    context = context_builder(envelope, results)

    assert context.provenance_status == "complete"
    assert [
        (p.provider, o.provider, o.value, o.value_type)
        for p in context.providers
        for o in p.observations
    ] == [
        ("openphish", "openphish", LOGIN, "url"),
        ("virustotal", "virustotal", LOGIN, "target"),
    ]


def test_context_keeps_successful_unknown_without_observations(context_builder):
    result = ProviderResult(provider="virustotal", verdict="unknown")
    context = context_builder(_context_envelope([result]), [result])

    assert context.provenance_status == "complete"
    (provider,) = context.providers
    assert provider.provider == "virustotal"
    assert provider.verdict == "unknown"
    assert provider.observations == ()


def test_context_deduplicates_equivalent_provider_evidence(
    context_builder, phish_result,
):
    duplicate = deepcopy(phish_result)
    duplicate.provider = " OpenPhish "
    duplicate.phishing_indicators.append(LOGIN)
    results = [phish_result, ProviderResult("virustotal", "unknown"), duplicate]

    context = context_builder(_context_envelope(results), results)

    assert context.provenance_status == "complete"
    assert [p.provider for p in context.providers] == ["openphish", "virustotal"]
    assert context.providers[0].observations == _on_target(build_provider_evidence(phish_result)).observations


@pytest.mark.parametrize(
    "field, value",
    [
        ("verdict", "suspicious"),
        ("threat_type", "other"),
        ("reference", "https://example.com/other"),
        ("phishing_indicators", [DOWNLOAD]),
    ],
)
def test_context_rejects_conflicting_provider_results(
    context_builder, phish_result, field, value
):
    second = deepcopy(phish_result)
    setattr(second, field, value)
    results = [phish_result, second]
    envelope = _context_envelope(results, target="example.com")

    with pytest.raises(ValueError):
        context_builder(envelope, results)


@pytest.mark.parametrize("with_result", [False, True])
def test_failed_context_discards_results(context_builder, phish_result, with_result):
    envelope = _context_envelope(collection_status="failed")
    results = [phish_result] if with_result else []

    context = context_builder(envelope, results)

    assert context.collection_status == "failed"
    assert context.provenance_status == "unavailable"
    assert context.providers == ()


@pytest.mark.parametrize("status", ["success", "partial"])
def test_context_never_reconstructs_providers_from_raw_data(
    context_builder, phish_result, status
):
    envelope = _context_envelope([phish_result], collection_status=status)

    context = context_builder(envelope, [])

    assert context.collection_status == status
    assert context.provenance_status == "unavailable"
    assert context.providers == ()


@pytest.mark.parametrize("status", ["success", "partial"])
def test_context_accepts_finalized_collector_metadata(
    context_builder, phish_result, status
):
    from datetime import datetime
    from uuid import UUID

    from common.envelope import CollectionEnvelope

    # Collector yeni kaydı oluştururken varsayılanları bir kez üretir.
    fields = _context_envelope([phish_result], collection_status=status).model_dump(
        exclude={"collection_id", "collected_at"}
    )
    record = CollectionEnvelope(**fields).model_dump()
    envelope = CollectionEnvelope.model_validate(record)
    assert {"collection_id", "collected_at"} <= envelope.model_fields_set

    context = context_builder(envelope, [phish_result])

    assert context.collection_id == UUID(record["collection_id"])
    assert context.observed_at == datetime.fromisoformat(
        record["collected_at"].replace("Z", "+00:00")
    )
    assert context.collection_status == status
    assert context.provenance_status == "complete"
    assert len(context.providers) == 1


def test_context_keeps_valid_evidence_from_other_providers(
    context_builder, phish_result, provider_builder
):
    unknown_source = ProviderResult(
        provider="unmapped", verdict="suspicious", malware_indicators=[DOWNLOAD]
    )
    results = [unknown_source, phish_result]

    context = context_builder(_context_envelope(results), results)

    assert context.provenance_status == "partial"
    unmapped, known = context.providers
    assert unmapped.provider == "unmapped"
    assert unmapped.verdict == "suspicious"
    assert unmapped.observations == ()
    assert known == _on_target(provider_builder(phish_result))


def test_context_keeps_supported_observations_from_mixed_result(
    context_builder, phish_result, provider_builder
):
    expected = _on_target(provider_builder(phish_result))
    phish_result.malware_indicators.append(DOWNLOAD)
    envelope = _context_envelope([phish_result])

    context = context_builder(envelope, [phish_result])

    assert context.collection_status == "success"
    assert context.provenance_status == "partial"
    assert context.providers == (expected,)
    assert phish_result.malware_indicators == [DOWNLOAD]


def test_context_keeps_verdict_when_no_indicator_can_be_mapped(context_builder):
    result = ProviderResult(
        provider="unmapped", verdict="suspicious", phishing_indicators=[LOGIN]
    )
    context = context_builder(_context_envelope([result]), [result])

    assert context.provenance_status == "partial"
    (provider,) = context.providers
    assert provider.provider == result.provider
    assert provider.verdict == result.verdict
    assert provider.observations == ()


def test_context_rejects_result_outside_sources(context_builder, phish_result):
    envelope = _context_envelope([phish_result], sources=["virustotal"])

    with pytest.raises(ValueError):
        context_builder(envelope, [phish_result])


def test_context_missing_result_preserves_only_available_source(
    context_builder, phish_result, provider_builder
):
    missing = ProviderResult("virustotal", "unknown")
    envelope = _context_envelope([phish_result, missing])

    context = context_builder(envelope, [phish_result])

    assert context.provenance_status == "partial"
    assert context.providers == (_on_target(provider_builder(phish_result)),)


def test_context_rejects_verdict_disagreement_with_envelope(
    context_builder, phish_result,
):
    envelope = _context_envelope([phish_result])
    envelope.raw_data["indicators"][0]["verdict"] = "harmless"

    with pytest.raises(ValueError):
        context_builder(envelope, [phish_result])


def test_context_does_not_attribute_extra_merged_indicator(
    context_builder, phish_result, provider_builder
):
    envelope = _context_envelope([phish_result])
    envelope.raw_data["phishing_indicators"].append(DOWNLOAD)

    context = context_builder(envelope, [phish_result])

    assert context.provenance_status == "partial"
    assert context.providers == (_on_target(provider_builder(phish_result)),)


def test_context_rejects_result_indicator_absent_from_envelope(
    context_builder, phish_result
):
    envelope = _context_envelope([phish_result])
    envelope.raw_data["phishing_indicators"].clear()

    with pytest.raises(ValueError):
        context_builder(envelope, [phish_result])


def test_context_mapping_gap_cannot_mask_invalid_verdict(context_builder):
    from pydantic import ValidationError

    result = ProviderResult(
        provider="unmapped", verdict="invalid", phishing_indicators=[LOGIN]
    )
    envelope = _context_envelope([result])

    with pytest.raises(ValidationError) as exc:
        context_builder(envelope, [result])

    assert any("verdict" in error["loc"] for error in exc.value.errors())


def test_context_propagates_invalid_provider_metadata(context_builder, phish_result):
    from pydantic import ValidationError

    # ProviderResult bir dataclass olduğundan çalışma zamanında türü zorlamaz.
    setattr(phish_result, "reference", 42)
    envelope = _context_envelope([phish_result])

    with pytest.raises(ValidationError) as exc:
        context_builder(envelope, [phish_result])

    assert any("reference" in error["loc"] for error in exc.value.errors())


def test_context_propagates_unrelated_value_error(
    context_builder, phish_result, monkeypatch
):
    from modules.reputation.evidence import builder

    def raise_unrelated_error(result):
        raise ValueError("Unexpected provider validation failure")

    monkeypatch.setattr(builder, "build_provider_evidence", raise_unrelated_error)
    envelope = _context_envelope([phish_result])

    with pytest.raises(ValueError, match="Unexpected provider validation failure"):
        context_builder(envelope, [phish_result])


def test_context_preserves_inputs_during_partial_recovery(
    context_builder, phish_result,
):
    phish_result.malware_indicators.append(DOWNLOAD)
    results = [phish_result, ProviderResult("virustotal", None)]
    envelope = _context_envelope(results)
    original_envelope = envelope.model_copy(deep=True)
    original_results = deepcopy(results)

    context = context_builder(envelope, results)

    assert context.provenance_status == "partial"
    assert envelope == original_envelope
    assert envelope.model_fields_set == original_envelope.model_fields_set
    assert results == original_results


def test_context_is_deterministic(context_builder, phish_result):
    results = [phish_result, ProviderResult("virustotal", "unknown")]
    envelope = _context_envelope(results)

    first = context_builder(envelope, results)
    second = context_builder(envelope, results)

    assert first == second
    assert len(first.providers) == 2


def test_built_context_json_round_trip(context_builder, phish_result):
    from modules.reputation.evidence.models import ReputationEvidenceContext

    envelope = _context_envelope([phish_result])
    context = context_builder(envelope, [phish_result])

    restored = ReputationEvidenceContext.model_validate_json(
        context.model_dump_json()
    )

    assert restored == context
    assert isinstance(restored.providers, tuple)
    assert restored.providers[0].observations == _on_target(build_provider_evidence(phish_result)).observations


# Aşama 4: Toplama kaydı ile sağlayıcı sonucunun bağımsız doğrulanması.


@pytest.mark.parametrize(
    "field, conflicting_value",
    [
        pytest.param("threat_type", "malware", id="threat-type"),
        pytest.param("reference", "https://example.com/other", id="reference"),
        pytest.param("reference", "https://example.com/Feed", id="path-case"),
    ],
)
def test_context_rejects_envelope_metadata_conflict(
    context_builder, phish_result, field, conflicting_value
):
    envelope = _context_envelope([phish_result])
    envelope.raw_data["indicators"][0][field] = conflicting_value

    with pytest.raises(ValueError):
        context_builder(envelope, [phish_result])


def test_context_accepts_optional_metadata_missing_on_both_sides(
    context_builder, phish_result
):
    phish_result.threat_type = None
    phish_result.reference = None
    envelope = _context_envelope([phish_result])
    indicator = envelope.raw_data["indicators"][0]
    del indicator["threat_type"]
    del indicator["reference"]

    context = context_builder(envelope, [phish_result])

    assert context.provenance_status == "complete"
    (evidence,) = context.providers
    assert evidence.threat_type is None
    assert evidence.reference is None


@pytest.mark.parametrize("field", ["threat_type", "reference"])
@pytest.mark.parametrize("missing_from", ["envelope", "result"])
def test_context_marks_one_sided_metadata_partial(
    context_builder, provider_builder, phish_result, field, missing_from
):
    envelope = _context_envelope([phish_result])
    if missing_from == "envelope":
        envelope.raw_data["indicators"][0][field] = None
    else:
        setattr(phish_result, field, None)
    expected = _on_target(provider_builder(phish_result))

    context = context_builder(envelope, [phish_result])

    assert context.provenance_status == "partial"
    assert context.providers == (expected,)


def test_context_preserves_reference_case_when_trimming_whitespace(
    context_builder, phish_result
):
    reference = "https://example.com/Report/AbC?id=XyZ"
    phish_result.reference = reference
    envelope = _context_envelope([phish_result])
    envelope.raw_data["indicators"][0]["reference"] = f" {reference}\t"

    context = context_builder(envelope, [phish_result])

    assert context.provenance_status == "complete"
    assert context.providers[0].reference == reference


def test_context_normalizes_threat_type_only_for_comparison(
    context_builder, phish_result
):
    phish_result.threat_type = "Phishing"
    envelope = _context_envelope([phish_result])
    envelope.raw_data["indicators"][0]["threat_type"] = " PHISHING\t"

    context = context_builder(envelope, [phish_result])

    assert context.provenance_status == "complete"
    assert context.providers[0].threat_type == "Phishing"
    assert phish_result.threat_type == "Phishing"
    assert envelope.raw_data["indicators"][0]["threat_type"] == " PHISHING\t"


def _assert_raw_validation_error(context_builder, envelope, result, location):
    from pydantic import ValidationError

    with pytest.raises(ValidationError) as exc:
        context_builder(envelope, [result])

    assert location in [error["loc"] for error in exc.value.errors()]


@pytest.mark.parametrize(
    "invalid, location",
    [
        pytest.param(None, ("indicators",), id="null-indicators"),
        pytest.param(["invalid"], ("indicators", 0), id="non-object-indicator"),
    ],
)
def test_context_validates_indicator_structure(
    context_builder, phish_result, invalid, location
):
    envelope = _context_envelope([phish_result])
    envelope.raw_data["indicators"] = invalid

    _assert_raw_validation_error(context_builder, envelope, phish_result, location)


@pytest.mark.parametrize(
    "field, invalid",
    [
        ("provider", 42),
        ("verdict", "invalid"),
        ("threat_type", 42),
        ("reference", 42),
        ("unexpected", "extra"),
    ],
)
def test_context_validates_envelope_indicator_fields(
    context_builder, phish_result, field, invalid
):
    envelope = _context_envelope([phish_result])
    envelope.raw_data["indicators"][0][field] = invalid

    _assert_raw_validation_error(
        context_builder, envelope, phish_result, ("indicators", 0, field)
    )


def test_context_rejects_extra_raw_data_field(context_builder, phish_result):
    envelope = _context_envelope([phish_result])
    envelope.raw_data["unexpected"] = []

    _assert_raw_validation_error(
        context_builder, envelope, phish_result, ("unexpected",)
    )


@pytest.mark.parametrize(
    "field", ["blacklist_matches", "phishing_indicators", "malware_indicators"]
)
@pytest.mark.parametrize(
    "invalid, suffix",
    [
        pytest.param(None, (), id="null-list"),
        pytest.param("invalid", (), id="string-as-list"),
        pytest.param([42], (0,), id="non-string-item"),
    ],
)
def test_context_validates_raw_indicator_lists(
    context_builder, phish_result, field, invalid, suffix
):
    envelope = _context_envelope([phish_result])
    envelope.raw_data[field] = invalid

    _assert_raw_validation_error(
        context_builder, envelope, phish_result, (field, *suffix)
    )


@pytest.mark.parametrize(
    "source_fields",
    [
        pytest.param({}, id="omitted"),
        pytest.param({"provider": None}, id="null"),
        pytest.param({"provider": ""}, id="empty"),
        pytest.param({"provider": " \t "}, id="whitespace"),
    ],
)
def test_context_preserves_evidence_but_marks_unattributed_indicator_partial(
    context_builder, provider_builder, phish_result, source_fields
):
    envelope = _context_envelope([phish_result])
    envelope.raw_data["indicators"].append(
        {**source_fields, "verdict": "suspicious"}
    )

    context = context_builder(envelope, [phish_result])

    assert context.provenance_status == "partial"
    assert context.providers == (_on_target(provider_builder(phish_result)),)


@pytest.mark.parametrize(
    "status, with_result",
    [
        pytest.param("failed", True, id="failed-collection"),
        pytest.param("success", False, id="empty-results"),
    ],
)
def test_context_short_circuits_before_raw_validation(
    context_builder, phish_result, status, with_result
):
    envelope = _context_envelope([phish_result], collection_status=status)
    envelope.raw_data["indicators"] = None
    results = [phish_result] if with_result else []

    context = context_builder(envelope, results)

    assert context.collection_status == status
    assert context.provenance_status == "unavailable"
    assert context.providers == ()


@pytest.mark.parametrize("field, invalid", [("verdict", "invalid"), ("reference", 42)])
def test_context_validates_result_independently_of_valid_envelope(
    context_builder, phish_result, field, invalid
):
    from pydantic import ValidationError

    envelope = _context_envelope([phish_result])
    setattr(phish_result, field, invalid)

    with pytest.raises(ValidationError) as exc:
        context_builder(envelope, [phish_result])

    assert (field,) in [error["loc"] for error in exc.value.errors()]


def _envelope_with_repeated_metadata(result, field, values):
    """Tek sağlayıcının indicator kayıtlarında yalnızca seçilen alanı değiştir."""
    envelope = _context_envelope([result])
    envelope.raw_data["indicators"] = [
        {**result.indicator(), field: value} for value in values
    ]
    return envelope


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
@pytest.mark.parametrize(
    "field, first, second",
    [
        pytest.param("threat_type", "phishing", "malware", id="threat-type"),
        pytest.param("reference", LOGIN, DOWNLOAD, id="reference"),
        pytest.param("reference", LOGIN, "https://example.com/login", id="path-case"),
    ],
)
def test_context_rejects_conflicting_duplicate_indicators(
    context_builder, phish_result, field, first, second, reverse
):
    # Çelişki yalnızca envelope içindeki iki kayıt arasında bulunuyor.
    setattr(phish_result, field, None)
    values = (second, first) if reverse else (first, second)
    envelope = _envelope_with_repeated_metadata(phish_result, field, values)

    with pytest.raises(ValueError):
        context_builder(envelope, [phish_result])


@pytest.mark.parametrize(
    "field, first, second",
    [
        ("threat_type", "phishing", "malware"),
        ("reference", LOGIN, DOWNLOAD),
    ],
)
@pytest.mark.parametrize(
    "order",
    [
        "AB-",
        "A-B",
        "BA-",
        "B-A",
        "-AB",
        "-BA",
        "A--B",
    ],
)
def test_context_rejects_duplicate_conflicts_despite_missing_metadata(
    context_builder, phish_result, field, first, second, order
):
    setattr(phish_result, field, None)
    by_symbol = {"A": first, "B": second, "-": None}
    values = [by_symbol[symbol] for symbol in order]
    envelope = _envelope_with_repeated_metadata(phish_result, field, values)

    with pytest.raises(ValueError):
        context_builder(envelope, [phish_result])


@pytest.mark.parametrize(
    "values",
    [
        pytest.param(("phishing", " PHISHING\t"), id="normalized-first"),
        pytest.param((" PHISHING\t", "phishing"), id="normalized-last"),
    ],
)
def test_context_accepts_equivalent_duplicate_threat_types(
    context_builder, provider_builder, phish_result, values
):
    envelope = _envelope_with_repeated_metadata(phish_result, "threat_type", values)
    expected = _on_target(provider_builder(phish_result))

    context = context_builder(envelope, [phish_result])

    assert context.provenance_status == "complete"
    assert context.providers == (expected,)


def test_context_accepts_identical_duplicate_indicators(
    context_builder, provider_builder, phish_result
):
    envelope = _context_envelope([phish_result])
    envelope.raw_data["indicators"].append(phish_result.indicator())
    expected = _on_target(provider_builder(phish_result))

    context = context_builder(envelope, [phish_result])

    assert context.provenance_status == "complete"
    assert context.providers == (expected,)


@pytest.mark.parametrize("field", ["threat_type", "reference"])
@pytest.mark.parametrize(
    "missing_first", [True, False], ids=["missing-first", "missing-last"]
)
def test_context_marks_incomplete_duplicate_metadata_partial(
    context_builder, provider_builder, phish_result, field, missing_first
):
    present = getattr(phish_result, field)
    values = (None, present) if missing_first else (present, None)
    envelope = _envelope_with_repeated_metadata(phish_result, field, values)
    expected = _on_target(provider_builder(phish_result))

    context = context_builder(envelope, [phish_result])

    assert context.provenance_status == "partial"
    assert context.providers == (expected,)
