"""Açıklanabilir Domain Risk Score hesaplama motoru."""

from __future__ import annotations

import math
from collections.abc import Iterable
from typing import Any

from modules.domain.analyzers.config import VALID_SEVERITIES
from modules.domain.analyzers.findings import Finding

from modules.domain.scoring.config import (
    CORRELATION_GROUPS,
    KNOWN_FINDING_CODES,
    MAX_RISK_SCORE,
    MIN_RISK_SCORE,
    NO_FINDINGS_NOTE,
    NOT_ASSESSABLE_NOTE,
    RISK_LEVEL_BOUNDS,
    SCORE_MODEL_VERSION,
    SEVERITY_ORDER,
    VALID_ASSESSMENT_STATUSES,
)
from modules.domain.scoring.models import RiskContribution, RiskScore


def _build_group_map() -> dict[str, str]:
    """Bulgu kodlarını korelasyon gruplarıyla eşleştirir."""
    result: dict[str, str] = {}

    for group, codes in CORRELATION_GROUPS.items():
        for code in codes:
            if code in result:
                raise ValueError(
                    f"{code!r} birden fazla korelasyon grubunda."
                )

            result[code] = group

    return result


def _is_valid_score(value: Any) -> bool:
    """Negatif olmayan, sonlu sayısal puanları doğrular."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False

    try:
        return math.isfinite(value) and value >= 0
    except (OverflowError, TypeError, ValueError):
        return False


def _risk_level(score: float) -> str:
    """Risk skorunu seviyeye dönüştürür."""
    if score < RISK_LEVEL_BOUNDS["medium"]:
        return "low"

    if score < RISK_LEVEL_BOUNDS["high"]:
        return "medium"

    if score < RISK_LEVEL_BOUNDS["critical"]:
        return "high"

    return "critical"


def _normalize_findings(
    findings: Iterable[Finding],
) -> tuple[list[RiskContribution], list[str], int]:
    """Bulguları doğrular, tekilleştirir ve sıralar."""

    if isinstance(findings, (str, bytes, dict)):
        raise TypeError(
            "findings bir Finding koleksiyonu olmalıdır."
        )

    if not isinstance(findings, Iterable):
        raise TypeError("findings iterable olmalıdır.")

    group_map = _build_group_map()

    unique: dict[str, RiskContribution] = {}
    notes: list[str] = []
    invalid_count = 0

    for finding in findings:
        if not isinstance(finding, Finding):
            invalid_count += 1
            notes.append("Finding olmayan kayıt atlandı.")
            continue

        code = finding.code

        if not isinstance(code, str) or not code.strip():
            invalid_count += 1
            notes.append("Geçersiz bulgu kodu nedeniyle kayıt atlandı.")
            continue

        code = code.strip()

        if (
            not isinstance(finding.severity, str)
            or finding.severity not in VALID_SEVERITIES
        ):
            invalid_count += 1
            notes.append(
                f"{code}: Geçersiz severity nedeniyle kayıt atlandı."
            )
            continue

        if not _is_valid_score(finding.score):
            invalid_count += 1
            notes.append(
                f"{code}: Geçersiz risk puanı nedeniyle kayıt atlandı."
            )
            continue

        points = min(float(finding.score), MAX_RISK_SCORE)

        if code not in KNOWN_FINDING_CODES:
            notes.append(
                f"{code}: Bilinmeyen bulgu kodu. "
                "Analyzer tarafından sağlanan score kullanıldı."
            )

        candidate = RiskContribution(
            code=code,
            severity=finding.severity,
            points=points,
            counted=True,
            group=group_map.get(code),
        )

        previous = unique.get(code)

        if previous is None:
            unique[code] = candidate
            continue

        notes.append(
            f"{code}: Tekrarlanan bulgu kodu tespit edildi; "
            "yalnızca en yüksek puanlı kayıt kullanılacak."
        )

        candidate_key = (
            candidate.points,
            SEVERITY_ORDER[candidate.severity],
        )

        previous_key = (
            previous.points,
            SEVERITY_ORDER[previous.severity],
        )

        if candidate_key > previous_key:
            unique[code] = candidate

    rows = sorted(
        unique.values(),
        key=lambda item: (-item.points, item.code),
    )

    return rows, notes, invalid_count


def _apply_correlation_rules(
    rows: list[RiskContribution],
) -> None:
    """Korelasyon grubunda yalnızca en yüksek puanlı bulguyu sayar."""

    highest_by_group: dict[str, str] = {}

    for row in rows:
        if row.group is None:
            continue

        previous_code = highest_by_group.get(row.group)

        if previous_code is None:
            highest_by_group[row.group] = row.code
            continue

        row.counted = False
        row.note = (
            f"{row.group} korelasyon grubunda "
            f"{previous_code} bulgusuyla ilişkili olduğu için "
            "çift sayımı önlemek amacıyla hesaba katılmadı."
        )


def _combine_independent_risks(
    rows: list[RiskContribution],
) -> float:
    """
    Bağımsız riskleri azalan getirili formülle birleştirir.

    Score = 100 * (1 - Π(1 - points_i / 100))
    """

    remaining_risk = 1.0

    for row in rows:
        if not row.counted:
            continue

        previous_score = (
            MAX_RISK_SCORE * (1.0 - remaining_risk)
        )

        remaining_risk *= (
            1.0 - row.points / MAX_RISK_SCORE
        )

        current_score = (
            MAX_RISK_SCORE * (1.0 - remaining_risk)
        )

        row.marginal = round(
            current_score - previous_score,
            2,
        )

    score = MAX_RISK_SCORE * (1.0 - remaining_risk)

    return round(
        max(
            MIN_RISK_SCORE,
            min(MAX_RISK_SCORE, score),
        ),
        2,
    )


def calculate_domain_risk(
    findings: Iterable[Finding],
    *,
    assessment_status: str = "assessed",
) -> RiskScore:
    """
    Domain bulgularından açıklanabilir Risk Score üretir.

    assessment_status:
        assessed       : Analiz tamamlandı.
        partial        : Analiz kısmen tamamlandı.
        not_assessable : Yeterli veri yok, skor üretilemez.
    """

    if (
        not isinstance(assessment_status, str)
        or assessment_status not in VALID_ASSESSMENT_STATUSES
    ):
        raise ValueError(
            f"Geçersiz assessment_status: {assessment_status!r}"
        )

    rows, notes, invalid_count = _normalize_findings(findings)

    if assessment_status == "not_assessable":
        notes.append(NOT_ASSESSABLE_NOTE)

        return RiskScore(
            score=None,
            level="not_assessed",
            assessment_status="not_assessable",
            model_version=SCORE_MODEL_VERSION,
            contributions=rows,
            notes=notes,
        )

    if not rows and invalid_count > 0:
        notes.append(NOT_ASSESSABLE_NOTE)

        return RiskScore(
            score=None,
            level="not_assessed",
            assessment_status="not_assessable",
            model_version=SCORE_MODEL_VERSION,
            contributions=[],
            notes=notes,
        )

    if invalid_count > 0 and assessment_status == "assessed":
        assessment_status = "partial"

        notes.append(
            "Bazı bulgular geçersiz olduğu için değerlendirme "
            "kısmi olarak işaretlendi."
        )

    if not rows:
        notes.append(NO_FINDINGS_NOTE)

        return RiskScore(
            score=0.0,
            level="low",
            assessment_status=assessment_status,
            model_version=SCORE_MODEL_VERSION,
            contributions=[],
            notes=notes,
        )

    _apply_correlation_rules(rows)

    score = _combine_independent_risks(rows)

    if not any(
        row.counted and row.points > 0
        for row in rows
    ):
        notes.append("Hesaba katılan pozitif risk puanlı bulgu yok.")

    if assessment_status == "partial":
        notes.append(
            "Skor yalnızca eldeki geçerli bulgulara dayanır. "
            "Eksik veri risk puanını otomatik olarak artırmaz."
        )

    return RiskScore(
        score=score,
        level=_risk_level(score),
        assessment_status=assessment_status,
        model_version=SCORE_MODEL_VERSION,
        contributions=rows,
        notes=notes,
    )
