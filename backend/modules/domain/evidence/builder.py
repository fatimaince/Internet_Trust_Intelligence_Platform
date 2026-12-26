
"""Domain analiz bulguları için izlenebilir evidence üretimi."""

from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from modules.domain.evidence.models import (
    EvidenceDraft,
    EvidenceValidationError,
)
from modules.domain.evidence.sources import get_finding_sources

from modules.domain.evidence.descriptions import create_description
from modules.domain.evidence.helpers import (
    EvidenceBuildError,
    get_collection_metadata,
    normalize_finding,
)
from modules.domain.evidence.normalizers import build_source_raw


DEFAULT_MAX_PER_FINDING = 10


def _create_evidence(
    finding: Mapping[str, Any],
    source_code: str,
    metadata: Mapping[str, Any],
    raw: dict[str, Any],
) -> EvidenceDraft:
    """Doğrulanmış EvidenceDraft nesnesi oluşturur."""

    description = create_description(
        finding=finding,
        source_code=source_code,
        target=metadata["target"],
        raw=raw,
    )

    return EvidenceDraft(
        finding_code=finding["code"],
        source_code=source_code,
        entity=metadata["target"],
        observed_at=metadata["collected_at"],
        collected_at=metadata["analyzed_at"],
        description=description,
        severity=finding["severity"],
        raw=raw,
    )


def _build_finding_evidence(
    finding: Mapping[str, Any],
    metadata: Mapping[str, Any],
    collection_result: Mapping[str, Any],
    max_per_finding: int,
) -> list[EvidenceDraft]:
    """Tek bir bulgu için destekleyici kanıtları üretir."""

    finding_code = finding["code"]
    source_codes = get_finding_sources(finding_code)

    if not source_codes:
        return []

    envelope = metadata["envelope"]
    available_sources = metadata["sources"]

    evidence_records: list[EvidenceDraft] = []

    for source_code in source_codes:
        if source_code not in available_sources:
            continue

        raw = build_source_raw(
            source_code=source_code,
            envelope=envelope,
            collection_result=collection_result,
        )

        if raw is None:
            continue

        # Boş DNS listeleri gibi geçerli gözlemleri korumak için
        # kaynak verisinin boş olup olmadığını ayrıca kontrol ediyoruz.
        if not raw:
            continue

        try:
            record = _create_evidence(
                finding=finding,
                source_code=source_code,
                metadata=metadata,
                raw=raw,
            )
        except EvidenceValidationError:
            raise
        except (TypeError, ValueError) as exc:
            raise EvidenceBuildError(
                f"{finding_code} için {source_code} kanıtı oluşturulamadı."
            ) from exc

        evidence_records.append(record)

        if len(evidence_records) >= max_per_finding:
            break

    return evidence_records


def build_evidence(
    collection_result: dict[str, Any],
    findings: Iterable[Any],
    analyzed_at: datetime | None = None,
    max_per_finding: int = DEFAULT_MAX_PER_FINDING,
) -> list[EvidenceDraft]:
    """Domain analiz bulguları için kanıt kayıtları üretir.

    Args:
        collection_result:
            DomainCollector.collect() tarafından döndürülen sonuç.

        findings:
            Domain Analyzer tarafından üretilen Finding nesneleri
            veya Finding sözlükleri.

        analyzed_at:
            Kanıt üretiminin gerçekleştirildiği saat.
            Verilmezse UTC sistem zamanı kullanılır.

        max_per_finding:
            Her bulgu için üretilebilecek maksimum kanıt sayısı.

    Returns:
        Bulgu kodu, kaynak, varlık, zaman ve ham veri içeren
        EvidenceDraft kayıtları.

    Notes:
        - Yalnızca başarılı kaynaklar kanıt üretiminde kullanılır.
        - Başarısız kaynaklardan olumlu veya olumsuz veri çıkarılmaz.
        - Kanıtın varlığı, bulgunun kesin doğrulandığı anlamına gelmez.
        - Bu fonksiyon veritabanına yazma işlemi yapmaz.
    """

    if not isinstance(collection_result, dict):
        raise TypeError(
            "collection_result bir dictionary olmalıdır."
        )

    if isinstance(findings, (str, bytes, Mapping)):
        raise TypeError(
            "findings bir Finding koleksiyonu olmalıdır."
        )

    if (
        isinstance(max_per_finding, bool)
        or not isinstance(max_per_finding, int)
        or max_per_finding < 1
    ):
        raise ValueError(
            "max_per_finding pozitif bir integer olmalıdır."
        )

    try:
        findings_list = list(findings)
    except TypeError as exc:
        raise TypeError(
            "findings yinelenebilir bir koleksiyon olmalıdır."
        ) from exc

    metadata = get_collection_metadata(
        collection_result=collection_result,
        analyzed_at=analyzed_at,
    )

    if metadata["collection_status"] == "failed":
        return []

    normalized_findings = [
        normalize_finding(finding)
        for finding in findings_list
    ]

    result: list[EvidenceDraft] = []

    # Aynı bulgunun aynı kaynaktan tekrar eklenmesini önler.
    seen: set[tuple[str, str, str]] = set()

    for finding in normalized_findings:
        records = _build_finding_evidence(
            finding=finding,
            metadata=metadata,
            collection_result=collection_result,
            max_per_finding=max_per_finding,
        )

        for record in records:
            fingerprint = (
                record.finding_code,
                record.source_code,
                record.entity,
            )

            if fingerprint in seen:
                continue

            seen.add(fingerprint)
            result.append(record)

    return result
