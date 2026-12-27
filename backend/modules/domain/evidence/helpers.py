
"""Domain evidence üretimi için yardımcı doğrulama fonksiyonları."""

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any


class EvidenceBuildError(ValueError):
    """Evidence üretimi için verilen girdiler geçersiz olduğunda oluşur."""


def get_mapping(
    value: Any,
    field_name: str,
) -> Mapping[str, Any]:
    """Bir alanın mapping olduğunu doğrular."""

    if not isinstance(value, Mapping):
        raise EvidenceBuildError(
            f"{field_name} bir mapping olmalıdır."
        )

    return value


def get_finding_value(
    finding: Any,
    field_name: str,
    default: Any = None,
) -> Any:
    """Finding nesnesinden veya sözlüğünden alan okur."""

    if isinstance(finding, Mapping):
        return finding.get(field_name, default)

    return getattr(finding, field_name, default)


def normalize_finding(
    finding: Any,
) -> dict[str, Any]:
    """Finding girdisini standart sözlüğe dönüştürür."""

    if hasattr(finding, "to_dict") and callable(finding.to_dict):
        finding = finding.to_dict()

    if not isinstance(finding, Mapping):
        raise EvidenceBuildError(
            "Finding bir Mapping veya to_dict() destekleyen nesne olmalıdır."
        )

    code = finding.get("code")
    severity = finding.get("severity")
    evidence = finding.get("evidence", {})

    if not isinstance(code, str) or not code.strip():
        raise EvidenceBuildError(
            "Finding code boş olmayan bir metin olmalıdır."
        )

    if not isinstance(severity, str):
        raise EvidenceBuildError(
            f"{code}: Finding severity metin olmalıdır."
        )

    if not isinstance(evidence, Mapping):
        raise EvidenceBuildError(
            f"{code}: Finding evidence bir mapping olmalıdır."
        )

    return {
        "code": code,
        "severity": severity,
        "title": finding.get("title"),
        "description": finding.get("description"),
        "evidence": dict(evidence),
    }


def parse_datetime(
    value: Any,
    field_name: str,
) -> datetime:
    """ISO tarih veya datetime değerini UTC'ye dönüştürür."""

    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise EvidenceBuildError(
                f"{field_name} geçerli bir ISO tarih olmalıdır."
            ) from exc

    if not isinstance(value, datetime):
        raise EvidenceBuildError(
            f"{field_name} datetime veya ISO tarih olmalıdır."
        )

    if value.tzinfo is None or value.utcoffset() is None:
        raise EvidenceBuildError(
            f"{field_name} saat dilimi bilgisi içermelidir."
        )

    return value.astimezone(timezone.utc)


def get_collection_metadata(
    collection_result: Mapping[str, Any],
    analyzed_at: datetime | None,
) -> dict[str, Any]:
    """CollectionEnvelope metadata alanlarını hazırlar."""

    envelope = collection_result.get("envelope", collection_result)

    if not isinstance(envelope, Mapping):
        raise EvidenceBuildError(
            "Collector envelope verisi bir mapping olmalıdır."
        )

    module = envelope.get("module")

    if module is not None and module != "domain":
        raise EvidenceBuildError(
            "Evidence Builder yalnızca domain envelope kabul eder."
        )

    target = envelope.get("target")

    if not isinstance(target, str) or not target.strip():
        raise EvidenceBuildError(
            "CollectionEnvelope target alanı bulunamadı."
        )

    sources = envelope.get("sources", [])

    if not isinstance(sources, (list, tuple, set)):
        raise EvidenceBuildError(
            "CollectionEnvelope sources alanı liste olmalıdır."
        )

    if any(not isinstance(source, str) for source in sources):
        raise EvidenceBuildError(
            "CollectionEnvelope sources metinlerden oluşmalıdır."
        )

    collection_status = envelope.get("collection_status")

    if collection_status not in {"success", "partial", "failed"}:
        raise EvidenceBuildError(
            "CollectionEnvelope collection_status geçersiz."
        )

    collected_at_value = envelope.get("collected_at")

    if collected_at_value is None:
        raise EvidenceBuildError(
            "CollectionEnvelope collected_at alanı bulunamadı."
        )

    collected_at = parse_datetime(
        collected_at_value,
        "collected_at",
    )

    if analyzed_at is None:
        analyzed_at = datetime.now(timezone.utc)
    else:
        analyzed_at = parse_datetime(
            analyzed_at,
            "analyzed_at",
        )

    return {
        "envelope": envelope,
        "target": target,
        "sources": frozenset(sources),
        "collection_status": collection_status,
        "collected_at": collected_at,
        "analyzed_at": analyzed_at,
        "collection_id": envelope.get("collection_id"),
        "assessment_id": envelope.get("assessment_id"),
    }
