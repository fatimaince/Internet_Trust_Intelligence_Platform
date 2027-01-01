"""Reputation sağlayıcı sonuçlarından kanıt oluşturur."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from types import MappingProxyType

from common.envelope import CollectionEnvelope

from ..providers.base import ProviderResult
from ..raw_data import ReputationRawData

from .evaluation import bind_observation
from .models import (
    EvidenceObservation,
    EvidenceValueType,
    IndicatorCategory,
    ProviderEvidence,
    ProvenanceStatus,
    ReputationEvidenceContext,
)


# Sağlayıcı ve kategoriye göre gösterge değerinin anlamı.
VALUE_TYPE_MAPPING: Mapping[
    tuple[str, IndicatorCategory],
    EvidenceValueType,
] = MappingProxyType({
    ("urlhaus", "blacklist"): "blacklist_name",
    ("urlhaus", "malware"): "url",
    ("virustotal", "phishing"): "target",
    ("virustotal", "malware"): "target",
    ("alienvault_otx", "phishing"): "pulse_name",
    ("alienvault_otx", "malware"): "malware_family",
    ("abuseipdb", "blacklist"): "provider_match",
    ("openphish", "blacklist"): "blacklist_name",
    ("openphish", "phishing"): "url",
})

class UnsupportedEvidenceMappingError(ValueError):
    """
    Sağlayıcı ve gösterge kategorisi arasında
    desteklenen bir eşleştirme bulunmadığında oluşur.
    """

def _resolve_value_type(
    provider: str,
    category: IndicatorCategory,
) -> EvidenceValueType:
    """
    Sağlayıcı ve kategori bilgisine göre
    gösterge değerinin anlamsal türünü belirler.
    """

    value_type = VALUE_TYPE_MAPPING.get(
        (provider, category)
    )

    if value_type is None:
        raise UnsupportedEvidenceMappingError(
            "Unsupported evidence mapping for "
            f"provider={provider!r}, category={category!r}."
        )

    return value_type


def build_observations(
    result: ProviderResult,
) -> tuple[EvidenceObservation, ...]:
    """
    Sağlayıcı sonucundan benzersiz kanıt gözlemleri oluşturur.

    Gösterge türlerini sağlayıcı ve kategori üzerinden
    belirler. İlk görülme sırasını korur.

    Orijinal sağlayıcı sonucunu değiştirmez.
    """

    provider = result.provider.strip().lower()

    observations: list[EvidenceObservation] = []

    seen: set[EvidenceObservation] = set()

    # Kategorilerin çıktı sırasını sabit tut.
    indicator_groups: tuple[
        tuple[IndicatorCategory, list[str]], ...
    ] = (
        ("blacklist", result.blacklist_matches),
        ("phishing", result.phishing_indicators),
        ("malware", result.malware_indicators),
    )

    for category, indicators in indicator_groups:

        for indicator in indicators:

            # Boş değerleri eşleştirmeden önce temizle.
            value = indicator.strip()

            if not value:
                continue

            # Kara liste isimlerini standart hale getir.
            if category == "blacklist":
                value = value.lower()

            # Sağlayıcıya özgü gösterge türünü belirle.
            value_type = _resolve_value_type(
                provider,
                category,
            )

            observation = EvidenceObservation(
                provider=provider,
                indicator_category=category,
                value=value,
                value_type=value_type,
            )

            # Normalize edilmiş tekrarları kaldır.
            if observation in seen:
                continue

            seen.add(observation)
            observations.append(observation)

    return tuple(observations)


def build_provider_evidence(
    result: ProviderResult,
) -> ProviderEvidence:
    """
    Tek bir sağlayıcı sonucundan doğrulanmış
    sağlayıcı kanıtı oluşturur.

    Eksik güvenlik kararını unknown olarak değerlendirir.
    Orijinal sağlayıcı sonucunu değiştirmez.
    """

    # Yalnızca eksik kararları unknown olarak değerlendir.
    verdict = (
        "unknown"
        if result.verdict is None
        else result.verdict
    )

    # Sağlayıcıya ait göstergeleri oluştur.
    observations = build_observations(result)

    # Sağlayıcı bilgilerini ve kanıtları doğrula.
    return ProviderEvidence.model_validate({
        "provider": result.provider,
        "verdict": verdict,
        "threat_type": result.threat_type,
        "reference": result.reference,
        "observations": observations,
    })



def _validate_envelope(
    envelope: CollectionEnvelope,
) -> None:
    """Kanıt oluşturulacak toplama kaydını doğrular."""

    if envelope.module != "reputation":
        raise ValueError(
            "Evidence requires a reputation collection record."
        )

    if "collection_id" not in envelope.model_fields_set:
        raise ValueError(
            "An existing collection_id is required."
        )

    if "collected_at" not in envelope.model_fields_set:
        raise ValueError(
            "An existing collected_at is required."
        )


def _build_available_evidence(
    result: ProviderResult,
) -> tuple[ProviderEvidence, bool]:
    """
    Sağlayıcının doğrulanabilir kanıtlarını oluşturur.

    Desteklenmeyen gösterge kategorileri bulunduğunda
    diğer geçerli göstergeleri korur.
    """

    try:
        return build_provider_evidence(result), False

    except UnsupportedEvidenceMappingError:
        provider = result.provider.strip().lower()

        # Orijinal sağlayıcı sonucunu değiştirmeden
        # yalnızca desteklenen kategorileri koru.
        supported_result = replace(
            result,
            blacklist_matches=(
                list(result.blacklist_matches)
                if (provider, "blacklist") in VALUE_TYPE_MAPPING
                else []
            ),
            phishing_indicators=(
                list(result.phishing_indicators)
                if (provider, "phishing") in VALUE_TYPE_MAPPING
                else []
            ),
            malware_indicators=(
                list(result.malware_indicators)
                if (provider, "malware") in VALUE_TYPE_MAPPING
                else []
            ),
        )

        return build_provider_evidence(supported_result), True


def _normalize_indicator_values(
    values: Sequence[str],
    *,
    lowercase: bool = False,
) -> set[str]:
    """Karşılaştırma için gösterge değerlerini normalize eder."""

    normalized: set[str] = set()

    for item in values:
        value = item.strip()

        if not value:
            continue

        if lowercase:
            value = value.lower()

        normalized.add(value)

    return normalized


def _normalize_metadata(
    value: str | None,
    *,
    lowercase: bool = False,
) -> str | None:
    """Metadata değerlerini karşılaştırma için hazırlar."""

    if value is None:
        return None

    normalized = value.strip()

    if not normalized:
        return None

    if lowercase:
        return normalized.lower()

    return normalized


def _check_provider_consistency(
    raw_data: ReputationRawData,
    providers: Mapping[str, ProviderEvidence],
) -> bool:
    """
    Sağlayıcı kararlarını ve metadata tutarlılığını doğrular.

    Eksik kaynak ilişkilerinde True döndürür.
    Çelişkili bilgilerde doğrulama hatası üretir.
    """

    incomplete = False

    verdicts: dict[str, str] = {}

    # Her sağlayıcının doğrulanmış metadata değerlerini koru.
    metadata: dict[tuple[str, str], str] = {}

    for indicator in raw_data.indicators:

        provider = _normalize_metadata(
            indicator.provider,
            lowercase=True,
        )

        if provider is None:
            incomplete = True
            continue

        verdict = (
            "unknown"
            if indicator.verdict is None
            else indicator.verdict
        )

        # Mükerrer sağlayıcı kararlarını doğrula.
        if provider in verdicts:
            if verdicts[provider] != verdict:
                raise ValueError(
                    f"Conflicting verdicts for provider: {provider}"
                )

        verdicts[provider] = verdict

        evidence = providers.get(provider)

        if evidence is None:
            incomplete = True

        elif evidence.verdict != verdict:
            raise ValueError(
                f"Verdict mismatch for provider: {provider}"
            )

        metadata_fields = (
            (
                "threat_type",
                indicator.threat_type,
                evidence.threat_type if evidence else None,
                True,
            ),
            (
                "reference",
                indicator.reference,
                evidence.reference if evidence else None,
                False,
            ),
        )

        for field, raw_value, result_value, lowercase in metadata_fields:

            envelope_value = _normalize_metadata(
                raw_value,
                lowercase=lowercase,
            )

            evidence_value = _normalize_metadata(
                result_value,
                lowercase=lowercase,
            )

            key = (provider, field)

            # Envelope içerisindeki mükerrer metadata
            # değerlerini bağımsız olarak karşılaştır.
            if envelope_value is not None:

                previous_value = metadata.get(key)

                if (
                    previous_value is not None
                    and previous_value != envelope_value
                ):
                    raise ValueError(
                        f"Conflicting {field} for provider: {provider}"
                    )

                # Eksik değerler mevcut bilgiyi silmemeli.
                metadata[key] = envelope_value

            # Envelope ve sağlayıcı metadata karşılaştırması.
            if envelope_value == evidence_value:
                continue

            if envelope_value is None or evidence_value is None:
                incomplete = True
                continue

            raise ValueError(
                f"{field} mismatch for provider: {provider}"
            )

    # Envelope içerisinde karşılığı olmayan sağlayıcılar.
    if providers.keys() - verdicts.keys():
        incomplete = True

    return incomplete


def _check_indicator_consistency(
    raw_data: ReputationRawData,
    results: Sequence[ProviderResult],
) -> bool:
    """
    Sağlayıcı göstergelerini birleşik kayıtla karşılaştırır.

    Kaynağı açıklanamayan ek göstergeler varsa True döner.
    """

    fields = (
        "blacklist_matches",
        "phishing_indicators",
        "malware_indicators",
    )

    incomplete = False

    for field in fields:
        lowercase = field == "blacklist_matches"

        envelope_values = _normalize_indicator_values(
            getattr(raw_data, field),
            lowercase=lowercase,
        )

        result_values: set[str] = set()

        for result in results:
            result_values.update(
                _normalize_indicator_values(
                    getattr(result, field),
                    lowercase=lowercase,
                )
            )

        # Sağlayıcı göstergeleri toplama kaydında bulunmalı.
        if result_values - envelope_values:
            raise ValueError(
                f"Provider indicators missing from envelope: {field}"
            )

        # Kaynağı belirlenemeyen ek göstergeler.
        if envelope_values - result_values:
            incomplete = True

    return incomplete


def build_evidence_context(
    envelope: CollectionEnvelope,
    results: Sequence[ProviderResult],
) -> ReputationEvidenceContext:
    """
    Reputation toplama kaydı ve sağlayıcı sonuçlarından
    doğrulanmış kanıt bağlamı oluşturur.

    Yeni kimlik veya zaman üretmez.
    Sağlayıcıları yeniden sorgulamaz.
    Orijinal girdileri değiştirmez.
    """

    _validate_envelope(envelope)

    providers: dict[str, ProviderEvidence] = {}

    provenance_status: ProvenanceStatus = "unavailable"

    if envelope.collection_status != "failed" and results:

        # Reputation modülüne özgü veri sözleşmesini doğrula.
        raw_data = ReputationRawData.model_validate(
            envelope.raw_data
        )

        sources = {
            source.strip().lower()
            for source in envelope.sources
        }

        incomplete = False

        for result in results:

            evidence, partial = _build_available_evidence(
                result
            )

            bound = tuple(
                bind_observation(obs, envelope.target, result.url_metadata.get(obs.value))
                for obs in evidence.observations
            )
            evidence = evidence.model_copy(update={"observations": bound})
            provider = evidence.provider

            if partial:
                incomplete = True

            # Sağlayıcı toplama kaynaklarında bulunmalı.
            if provider not in sources:
                raise ValueError(
                    f"Provider missing from sources: {provider}"
                )

            # Eşdeğer sağlayıcı sonuçlarını tekilleştir.
            if provider in providers:
                if providers[provider] != evidence:
                    raise ValueError(
                        f"Conflicting provider evidence: {provider}"
                    )

                continue

            providers[provider] = evidence

        # Eksik sağlayıcı sonuçlarını belirle.
        if sources - providers.keys():
            incomplete = True

        # Sağlayıcı kararlarını ve metadata bilgilerini doğrula.
        if _check_provider_consistency(raw_data, providers):
            incomplete = True

        # Birleşik gösterge listelerini doğrula.
        if _check_indicator_consistency(raw_data, results):
            incomplete = True

        provenance_status = (
            "partial" if incomplete else "complete"
        )

    return ReputationEvidenceContext.model_validate({
        "assessment_id": envelope.assessment_id,
        "collection_id": envelope.collection_id,
        "entity": envelope.target,
        "observed_at": envelope.collected_at,
        "collection_status": envelope.collection_status,
        "provenance_status": provenance_status,
        "providers": tuple(providers.values()),
    })