
"""Domain bulgu ve kanıt kayıtlarını veritabanına aktarır."""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any

from app.database.repositories import (
    EvidenceRepository,
    FindingRepository,
)


class DomainPersistenceError(RuntimeError):
    """Domain verileri kaydedilemediğinde yükseltilir."""


VALID_SEVERITIES = {
    "info",
    "low",
    "medium",
    "high",
    "critical",
}


def _validate_json(value: Any, path: str = "root") -> None:
    """Değerin JSON ile uyumlu olduğunu doğrular."""

    if value is None or isinstance(value, (str, bool, int)):
        return

    if isinstance(value, float):
        if not math.isfinite(value):
            raise DomainPersistenceError(
                f"Sonlu olmayan sayısal değer: {path}"
            )
        return

    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_json(item, f"{path}[{index}]")
        return

    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise DomainPersistenceError(
                    f"JSON anahtarı metin olmalıdır: {path}"
                )
            _validate_json(item, f"{path}.{key}")
        return

    raise DomainPersistenceError(
        f"JSON ile uyumsuz veri türü: {path}"
    )


def _validate_text(value: Any, field: str) -> str:
    """Zorunlu metin alanını doğrular."""

    if not isinstance(value, str) or not value.strip():
        raise DomainPersistenceError(
            f"Geçersiz bulgu alanı: {field}"
        )

    return value.strip()


def _finding_row(
    analysis_id: str,
    item: dict,
    *,
    is_anomaly: bool,
    analyzer_version: str | None = None,
) -> dict:
    """Analyzer veya Anomaly kaydını veritabanı biçimine dönüştürür."""

    code = _validate_text(item.get("code"), "code")
    title = _validate_text(item.get("title"), "title")
    description = item.get("description", "")

    if not isinstance(description, str):
        raise DomainPersistenceError(
            f"{code} için açıklama geçersiz."
        )

    severity = _validate_text(item.get("severity"), "severity")

    if severity not in VALID_SEVERITIES:
        raise DomainPersistenceError(
            f"{code} için geçersiz önem seviyesi: {severity}"
        )

    evidence = item.get("evidence", {})
    if not isinstance(evidence, dict):
        evidence = {}

    details = {
        "evidence": evidence,
        "recommendation": item.get("recommendation"),
    }

    if is_anomaly:
        details.update(
            {
                "feature": item.get("feature"),
                "value": item.get("value"),
                "anomaly_type": item.get("anomaly_type"),
                "score": item.get("score"),
                "detection_method": item.get("detection_method"),
            }
        )
        rule_version = item.get("detection_method")
        category = "anomaly"
    else:
        details["score"] = item.get("score")
        rule_version = analyzer_version
        category = "indicator"

    _validate_json(details)

    return {
        "analysis_id": analysis_id,
        "code": code,
        "title": title,
        "category": category,
        "severity": severity,
        "is_anomaly": is_anomaly,
        "rationale": description,
        "entity": item.get("entity"),
        "details": details,
        "rule_version": rule_version,
    }


def build_domain_finding_rows(
    analysis_id: str,
    analysis_result: dict,
    anomaly_result: dict,
) -> tuple[list[dict], int]:
    """Analyzer ve Anomaly sonuçlarından veritabanı kayıtları üretir."""

    if not isinstance(analysis_result, dict):
        raise DomainPersistenceError("Analyzer sonucu geçersiz.")

    if not isinstance(anomaly_result, dict):
        raise DomainPersistenceError("Anomali sonucu geçersiz.")

    findings = analysis_result.get("findings", [])
    anomalies = anomaly_result.get("anomalies", [])

    if not isinstance(findings, list):
        raise DomainPersistenceError("Analyzer bulgu listesi geçersiz.")

    if not isinstance(anomalies, list):
        raise DomainPersistenceError("Anomali listesi geçersiz.")

    rows: list[dict] = []
    seen: set[tuple[str, bool]] = set()

    analyzer_version = analysis_result.get("analyzer_version")

    for item in findings:
        if not isinstance(item, dict):
            raise DomainPersistenceError(
                "Analyzer bulgusu sözlük biçiminde olmalıdır."
            )

        row = _finding_row(
            analysis_id,
            item,
            is_anomaly=False,
            analyzer_version=analyzer_version,
        )

        key = (row["code"], False)
        if key not in seen:
            rows.append(row)
            seen.add(key)

    analyzer_count = len(rows)

    for item in anomalies:
        if not isinstance(item, dict):
            raise DomainPersistenceError(
                "Anomali kaydı sözlük biçiminde olmalıdır."
            )

        row = _finding_row(
            analysis_id,
            item,
            is_anomaly=True,
        )

        key = (row["code"], True)
        if key not in seen:
            rows.append(row)
            seen.add(key)

    return rows, analyzer_count


def _validate_inserted(
    inserted: Any,
    expected_count: int,
) -> list[dict]:
    """Toplu kayıt sonucunun eksiksiz ve kimlikli olduğunu doğrular."""

    if not isinstance(inserted, list):
        raise DomainPersistenceError(
            "Veritabanı kayıt sonucu liste değil."
        )

    if len(inserted) != expected_count:
        raise DomainPersistenceError(
            "Veritabanı beklenen sayıda kayıt döndürmedi."
        )

    for row in inserted:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("id"), str)
            or not row["id"].strip()
        ):
            raise DomainPersistenceError(
                "Kayıt sonucunda geçerli kimlik bulunamadı."
            )

    return inserted


def save_domain_findings(
    client: Any,
    analysis_id: str,
    analysis_result: dict,
    anomaly_result: dict,
) -> dict[str, str]:
    """Bulguları kaydeder ve bulgu kodu-ID eşlemesini döndürür."""

    rows, _ = build_domain_finding_rows(
        analysis_id,
        analysis_result,
        anomaly_result,
    )

    if not rows:
        return {}

    try:
        inserted = FindingRepository(client).add_many(rows)
        inserted = _validate_inserted(inserted, len(rows))
    except DomainPersistenceError:
        raise
    except Exception as exc:
        raise DomainPersistenceError(
            "Domain bulguları veritabanına kaydedilemedi."
        ) from exc

    mapping: dict[str, str] = {}

    for source_row, inserted_row in zip(rows, inserted):
        code = source_row["code"]

        # Aynı kod Analyzer ve Anomaly içinde bulunabilir.
        # Kanıt oluşturucu Analyzer bulgularını kullandığı için
        # eşlemede Analyzer kaydına öncelik verilir.
        if not source_row["is_anomaly"]:
            mapping[code] = inserted_row["id"]
        else:
            mapping.setdefault(code, inserted_row["id"])

    return mapping


def _timestamp(value: Any, field: str) -> str | None:
    """Tarih alanını ISO 8601 metnine dönüştürür."""

    if value is None:
        return None

    if not isinstance(value, datetime):
        raise DomainPersistenceError(
            f"Kanıt tarihi geçersiz: {field}"
        )

    return value.isoformat()


def save_domain_evidence(
    client: Any,
    analysis_id: str,
    evidence_records: list,
    finding_ids: dict[str, str],
    source_ids: dict[str, str],
) -> int:
    """Kanıtları bulgu ve kaynak kimlikleriyle veritabanına kaydeder."""

    if not isinstance(evidence_records, list):
        raise DomainPersistenceError("Kanıt listesi geçersiz.")

    if not isinstance(finding_ids, dict) or not isinstance(source_ids, dict):
        raise DomainPersistenceError("Bulgu veya kaynak eşlemesi geçersiz.")

    rows: list[dict] = []
    seen: set[tuple[str, str, str]] = set()

    for evidence in evidence_records:
        finding_code = getattr(evidence, "finding_code", None)
        source_code = getattr(evidence, "source_code", None)
        entity = getattr(evidence, "entity", None)

        if not all(
            isinstance(value, str) and value.strip()
            for value in (finding_code, source_code, entity)
        ):
            raise DomainPersistenceError(
                "Kanıtın bulgu, kaynak veya varlık bilgisi geçersiz."
            )

        finding_id = finding_ids.get(finding_code)
        source_id = source_ids.get(source_code)

        if not finding_id or not source_id:
            raise DomainPersistenceError(
                f"Kanıt ilişkisi çözümlenemedi: "
                f"{finding_code}/{source_code}"
            )

        fingerprint = (finding_code, source_code, entity)
        if fingerprint in seen:
            continue

        raw = getattr(evidence, "raw", None)
        if not isinstance(raw, dict):
            raise DomainPersistenceError(
                "Kanıt ham verisi sözlük olmalıdır."
            )

        _validate_json(raw)

        description = getattr(evidence, "description", None)
        severity = getattr(evidence, "severity", None)

        if not isinstance(description, str) or not description.strip():
            raise DomainPersistenceError(
                "Kanıt açıklaması geçersiz."
            )

        if severity not in VALID_SEVERITIES:
            raise DomainPersistenceError(
                "Kanıt önem seviyesi geçersiz."
            )

        rows.append(
            {
                "analysis_id": analysis_id,
                "finding_id": finding_id,
                "source_id": source_id,
                "entity": entity,
                "observed_at": _timestamp(
                    getattr(evidence, "observed_at", None),
                    "observed_at",
                ),
                "collected_at": _timestamp(
                    getattr(evidence, "collected_at", None),
                    "collected_at",
                ),
                "description": description,
                "severity": severity,
                "raw": raw,
            }
        )
        seen.add(fingerprint)

    if not rows:
        return 0

    try:
        inserted = EvidenceRepository(client).add_many(rows)
        inserted = _validate_inserted(inserted, len(rows))
    except DomainPersistenceError:
        raise
    except Exception as exc:
        raise DomainPersistenceError(
            "Domain kanıtları veritabanına kaydedilemedi."
        ) from exc

    return len(inserted)


__all__ = [
    "DomainPersistenceError",
    "build_domain_finding_rows",
    "save_domain_evidence",
    "save_domain_findings",
]
