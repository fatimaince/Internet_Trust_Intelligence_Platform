
"""Domain analiz algoritmasının ana motoru."""

import math
from collections.abc import Mapping
from typing import Any

from modules.domain.analyzers.config import (
    ANALYZER_VERSION,
    BOOLEAN_FEATURES,
    CONFIDENCE_THRESHOLDS,
    FEATURE_VERSION,
    NON_NEGATIVE_NUMERIC_FEATURES,
    RISK_LEVEL_ORDER,
    SEVERITY_ORDER,
    SIGNED_NUMERIC_FEATURES,
    SOURCE_WEIGHTS,
)
from modules.domain.analyzers.findings import Finding
from modules.domain.analyzers.rules import evaluate_domain_rules
from modules.domain.scoring import calculate_domain_risk


def _extract_features(
    feature_result: Mapping[str, Any],
) -> dict[str, Any]:
    """Feature çıktısından analiz edilecek özellikleri ayıklar."""
    nested = feature_result.get("features")

    if isinstance(nested, Mapping):
        return dict(nested)

    metadata = {
        "evidence",
        "data_quality_issues",
        "feature_version",
    }

    return {
        key: value
        for key, value in feature_result.items()
        if key not in metadata
    }


def _calculate_risk_score(findings: list[Finding]) -> int:
    """Bulgu puanlarını toplar ve sonucu 0-100 aralığında sınırlar."""
    total = 0

    for finding in findings:
        value = getattr(finding, "score", None)

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
        ):
            continue

        if isinstance(value, int):
            if value <= 0:
                continue

            total = min(100, total + min(value, 100))
        else:
            if not math.isfinite(value) or value <= 0:
                continue

            total = min(100, total + value)

        if total >= 100:
            return 100

    return max(0, min(100, int(round(total))))


def _get_score_risk_level(score: int) -> str:
    """Risk puanını risk seviyesine dönüştürür."""
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def _get_risk_level(
    score: int,
    findings: list[Finding],
) -> str:
    """Puan ve bulgu şiddetinden daha yüksek risk seviyesini seçer."""
    score_level = _get_score_risk_level(score)

    highest = max(
        (
            SEVERITY_ORDER.get(item.severity, 0)
            if isinstance(getattr(item, "severity", None), str)
            else 0
            for item in findings
        ),
        default=0,
    )

    severity_level = {
        0: "low",
        1: "low",
        2: "medium",
        3: "high",
        4: "critical",
    }.get(highest, "low")

    return max(
        (score_level, severity_level),
        key=lambda level: RISK_LEVEL_ORDER[level],
    )


def _normalize_data_quality_issues(value: Any) -> list[str]:
    """Veri kalitesi uyarılarını temizler ve tekrarları kaldırır."""
    if not isinstance(value, (list, tuple)):
        return []

    result: list[str] = []
    seen: set[str] = set()

    for issue in value:
        if isinstance(issue, str):
            normalized = issue.strip()

            if normalized and normalized not in seen:
                result.append(normalized)
                seen.add(normalized)

    return result


def _is_finite_number(value: Any) -> bool:
    """Bool olmayan sonlu sayısal değerleri doğrular."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False

    try:
        return math.isfinite(value)
    except (OverflowError, TypeError, ValueError):
        return False


def _validate_features(features: Mapping[str, Any]) -> list[str]:
    """Feature tiplerini ve sayısal değerlerini kontrol eder."""
    warnings: list[str] = []

    for name in BOOLEAN_FEATURES:
        value = features.get(name)

        if name in features and value is not None and type(value) is not bool:
            warnings.append(f"INVALID_BOOLEAN_FEATURE:{name}")

    for name in NON_NEGATIVE_NUMERIC_FEATURES:
        value = features.get(name)

        if value is not None and (
            not _is_finite_number(value) or value < 0
        ):
            warnings.append(f"INVALID_NUMERIC_FEATURE:{name}")

    for name in SIGNED_NUMERIC_FEATURES:
        value = features.get(name)

        if value is not None and not _is_finite_number(value):
            warnings.append(f"INVALID_NUMERIC_FEATURE:{name}")

    return warnings


def _calculate_source_coverage(
    features: Mapping[str, Any],
) -> dict[str, Any]:
    """Bilinen kaynak durumlarına göre veri kapsamını hesaplar."""
    available: list[str] = []
    unavailable: list[str] = []
    unknown: list[str] = []

    coverage = 0.0
    known_weight = 0.0

    for name, weight in SOURCE_WEIGHTS.items():
        state = features.get(name)

        if state is True:
            available.append(name)
            coverage += weight
            known_weight += weight

        elif state is False:
            unavailable.append(name)
            known_weight += weight

        else:
            unknown.append(name)

    return {
        "score": round(coverage, 2),
        "known_weight": round(known_weight, 2),
        "available": available,
        "unavailable": unavailable,
        "unknown": unknown,
    }


def _get_analysis_confidence(
    source_coverage: Mapping[str, Any],
    issues: list[str],
    has_validation_warnings: bool = False,
) -> str:
    """Veri kapsamı ve kalitesine göre analiz güvenini belirler."""
    coverage = source_coverage["score"]
    known_weight = source_coverage["known_weight"]
    unknown = source_coverage["unknown"]

    if known_weight == 0 or unknown or has_validation_warnings:
        return "low"

    if coverage >= CONFIDENCE_THRESHOLDS["high"] and not issues:
        return "high"

    if coverage >= CONFIDENCE_THRESHOLDS["medium"] and len(issues) <= 2:
        return "medium"

    return "low"


def _create_score_breakdown(
    findings: list[Finding],
) -> dict[str, int]:
    """Her bulgunun risk puanını ayrı gösterir."""
    return {
        item.code: item.score
        for item in findings
    }


def _create_summary(
    risk_level: str,
    findings: list[Finding],
    confidence: str,
) -> str:
    """Analiz sonuçları için açıklayıcı özet oluşturur."""
    if findings:
        titles = ", ".join(item.title for item in findings)

        summary = (
            f"Analiz sonucunda {len(findings)} bulgu tespit edildi. "
            f"Risk seviyesi: {risk_level}. Bulgular: {titles}."
        )
    else:
        summary = (
            "Tanımlı analiz kurallarına göre belirgin bir risk bulgusu "
            "tespit edilmedi. Bu sonuç domain'in kesin olarak güvenli "
            "olduğunu göstermez."
        )

    if confidence == "low":
        summary += (
            " Veri kapsamı veya veri kalitesi sınırlı olduğu için "
            "analiz güveni düşüktür."
        )
    elif confidence == "medium":
        summary += (
            " Bazı kaynak veya veri kalitesi sınırlamaları "
            "analiz güvenini düşürmektedir."
        )

    return summary


def analyze_domain_features(
    feature_result: Mapping[str, Any],
) -> dict[str, Any]:
    """Domain özelliklerini açıklanabilir analiz sonucuna dönüştürür."""
    if not isinstance(feature_result, Mapping):
        raise TypeError(
            "feature_result bir sözlük veya Mapping olmalıdır."
        )

    features = _extract_features(feature_result)

    validation_warnings = _validate_features(features)

    feature_version = feature_result.get("feature_version", "unknown")

    if feature_version not in ("unknown", None, FEATURE_VERSION):
        validation_warnings.append(
            f"UNSUPPORTED_FEATURE_VERSION:{feature_version}"
        )

    # Geçersiz özellikleri kurallara sokmamak için temiz bir kopya oluştur.
    validated_features = dict(features)

    for name in BOOLEAN_FEATURES:
        value = validated_features.get(name)
        if name in validated_features and value is not None and type(value) is not bool:
            validated_features.pop(name)

    for name in NON_NEGATIVE_NUMERIC_FEATURES:
        value = validated_features.get(name)
        if value is not None and (
            not _is_finite_number(value) or value < 0
        ):
            validated_features.pop(name)

    for name in SIGNED_NUMERIC_FEATURES:
        value = validated_features.get(name)
        if value is not None and not _is_finite_number(value):
            validated_features.pop(name)

    findings = evaluate_domain_rules(validated_features)

    risk_result = calculate_domain_risk(findings)

    risk_score = risk_result.score
    risk_level = risk_result.level

    issues = _normalize_data_quality_issues(
        feature_result.get("data_quality_issues", [])
    )

    raw_evidence = feature_result.get("evidence", {})
    evidence = (
        dict(raw_evidence)
        if isinstance(raw_evidence, Mapping)
        else {}
    )

    source_coverage = _calculate_source_coverage(features)

    confidence = _get_analysis_confidence(
        source_coverage,
        issues,
        has_validation_warnings=bool(validation_warnings),
    )

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_assessment_status": risk_result.assessment_status,
        "risk_model_version": risk_result.model_version,
        "risk_contributions": [
            contribution.to_dict()
            if hasattr(contribution, "to_dict")
            else {
                "code": contribution.code,
                "severity": contribution.severity,
                "points": contribution.points,
                "counted": contribution.counted,
                "marginal": contribution.marginal,
                "group": contribution.group,
                "note": contribution.note,
            }
            for contribution in risk_result.contributions
        ],
        "risk_notes": risk_result.notes,
        "analysis_confidence": confidence,
        "summary": _create_summary(
            risk_level,
            findings,
            confidence,
        ),
        "findings": [
            item.to_dict()
            for item in findings
        ],
        "score_breakdown": _create_score_breakdown(findings),
        "source_coverage": source_coverage,
        "feature_version": feature_version,
        "analyzer_version": ANALYZER_VERSION,
        "data_quality_issues": issues,
        "validation_warnings": validation_warnings,
        "evidence": evidence,
    }
