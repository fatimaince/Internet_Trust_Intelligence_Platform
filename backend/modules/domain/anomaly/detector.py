
"""Gelişmiş ve kaynak farkındalıklı domain anomali tespit motoru."""

from collections.abc import Mapping
from math import isfinite
from typing import Any

from modules.domain.anomaly.config import (
    ANOMALY_DETECTOR_VERSION,
    ANOMALY_RULES,
    ANOMALY_THRESHOLDS,
    BOOLEAN_FEATURES,
    CONFIDENCE_LEVELS,
    FEATURE_GROUPS,
    INTEGER_FEATURES,
    NON_NEGATIVE_NUMERIC_FEATURES,
    SIGNED_NUMERIC_FEATURES,
    SOURCE_WEIGHTS,
    SUPPORTED_FEATURE_VERSION,
)
from modules.domain.anomaly.models import Anomaly


def _is_number(value: Any) -> bool:
    """Bir değerin sonlu ve geçerli bir sayı olup olmadığını kontrol eder."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and isfinite(value)
    )


def _extract_features(
    feature_result: Any,
) -> tuple[dict, dict, list, Any]:
    """Feature engineering çıktısını güvenli biçimde ayrıştırır."""
    if not isinstance(feature_result, Mapping):
        return {}, {}, ["Feature result must be a mapping."], None

    raw_features = feature_result.get("features", feature_result)

    if not isinstance(raw_features, Mapping):
        return (
            {},
            {},
            ["The 'features' field must be a mapping."],
            feature_result.get("feature_version"),
        )

    features = dict(raw_features)

    evidence = feature_result.get("evidence", {})
    if not isinstance(evidence, Mapping):
        evidence = {}

    issues = feature_result.get("data_quality_issues", [])

    if not isinstance(issues, (list, tuple)):
        issues = ["data_quality_issues must be a list."]
    else:
        issues = [str(item) for item in issues]

    return (
        features,
        dict(evidence),
        issues,
        feature_result.get("feature_version"),
    )


def _validate_features(features: dict) -> list[str]:
    """Özelliklerin türlerini, sayısal aralıklarını ve tutarlılığını denetler."""
    warnings: list[str] = []

    for name in BOOLEAN_FEATURES:
        if name in features and features[name] is not None:
            if not isinstance(features[name], bool):
                warnings.append(f"INVALID_BOOLEAN:{name}")

    numeric_fields = (
        NON_NEGATIVE_NUMERIC_FEATURES | SIGNED_NUMERIC_FEATURES
    )

    for name in numeric_fields:
        if name not in features or features[name] is None:
            continue

        value = features[name]

        if not _is_number(value):
            warnings.append(f"INVALID_NUMBER:{name}")
            continue

        if name in NON_NEGATIVE_NUMERIC_FEATURES and value < 0:
            warnings.append(f"NEGATIVE_VALUE:{name}")

        if name in INTEGER_FEATURES and not float(value).is_integer():
            warnings.append(f"NON_INTEGER_VALUE:{name}")

    # CT verilerindeki zaman aralıklarının ve toplamların tutarlılığını denetler.
    consistency_pairs = (
        ("ct_recent_30_days_count", "ct_recent_90_days_count"),
        ("ct_recent_90_days_count", "ct_certificate_count"),
        ("ct_wildcard_name_count", "ct_unique_name_count"),
        ("ct_latest_certificate_age_days", "ct_oldest_certificate_age_days"),
    )

    for smaller, larger in consistency_pairs:
        left = features.get(smaller)
        right = features.get(larger)

        if _is_number(left) and _is_number(right) and left > right:
            warnings.append(f"FEATURE_INCONSISTENCY:{smaller}>{larger}")

    # DNS kayıtlarının alt toplamının genel toplamı aşmaması gerekir.
    dns_fields = (
        "dns_a_record_count",
        "dns_aaaa_record_count",
        "dns_ns_record_count",
        "dns_mx_record_count",
        "dns_txt_record_count",
    )

    dns_values = [features.get(name) for name in dns_fields]
    dns_total = features.get("dns_record_count")

    if (
        _is_number(dns_total)
        and all(_is_number(value) for value in dns_values)
        and sum(dns_values) > dns_total
    ):
        warnings.append("FEATURE_INCONSISTENCY:dns_record_subtotal")

    return warnings


def _valid(features: dict, name: str) -> bool:
    """Belirtilen özelliğin geçerli bir sayısal değere sahip olup olmadığını kontrol eder."""
    return _is_number(features.get(name))


def _emit(
    anomalies: list[Anomaly],
    code: str,
    value: Any,
    extra_evidence: dict | None = None,
) -> None:
    """Yapılandırılmış kurala göre yeni bir anomali sonucu oluşturur."""
    rule = ANOMALY_RULES[code]

    evidence = {"rule": code}

    if extra_evidence:
        evidence.update(extra_evidence)

    anomalies.append(
        Anomaly(
            code=code,
            title=rule["title"],
            description=rule["description"],
            feature=rule["feature"],
            value=value,
            anomaly_type=rule["group"],
            severity=rule["severity"],
            score=rule["score"],
            evidence=evidence,
            recommendation=rule["recommendation"],
            detection_method=rule["method"],
        )
    )


def _detect_structure(features: dict, anomalies: list[Anomaly]) -> None:
    """Domain uzunluğu, entropisi ve alt alan yapısını analiz eder."""
    thresholds = ANOMALY_THRESHOLDS

    if (
        _valid(features, "domain_length")
        and features["domain_length"] > thresholds["domain_length"]
    ):
        _emit(anomalies, "DOMAIN_UNUSUALLY_LONG", features["domain_length"])

    if (
        _valid(features, "registered_domain_entropy")
        and features["registered_domain_entropy"]
        > thresholds["registered_domain_entropy"]
    ):
        _emit(
            anomalies,
            "DOMAIN_HIGH_ENTROPY",
            features["registered_domain_entropy"],
        )

    if (
        _valid(features, "subdomain_depth")
        and features["subdomain_depth"] > thresholds["subdomain_depth"]
    ):
        _emit(anomalies, "DOMAIN_DEEP_SUBDOMAIN", features["subdomain_depth"])

    high_entropy = (
        _valid(features, "registered_domain_entropy")
        and features["registered_domain_entropy"]
        > thresholds["registered_domain_entropy"]
    )

    deep = (
        _valid(features, "subdomain_depth")
        and features["subdomain_depth"] > thresholds["subdomain_depth"]
    )

    if features.get("is_idn") is True and high_entropy:
        _emit(
            anomalies,
            "IDN_HIGH_ENTROPY_COMBINATION",
            True,
            {
                "registered_domain_entropy":
                    features["registered_domain_entropy"]
            },
        )

    if deep and high_entropy:
        _emit(
            anomalies,
            "DEEP_SUBDOMAIN_HIGH_ENTROPY",
            features["subdomain_depth"],
            {
                "registered_domain_entropy":
                    features["registered_domain_entropy"]
            },
        )


def _detect_registration(
    features: dict,
    anomalies: list[Anomaly],
) -> None:
    """RDAP verilerinden domain yaşı ve sona erme risklerini analiz eder."""
    if features.get("rdap_available") is not True:
        return

    age = features.get("domain_age_days")

    if (
        _is_number(age)
        and age < ANOMALY_THRESHOLDS["new_domain_age_days"]
    ):
        _emit(anomalies, "NEW_DOMAIN", age)

    expiration = features.get("days_until_expiration")

    if (
        _is_number(expiration)
        and 0 <= expiration <= ANOMALY_THRESHOLDS["expiration_soon_days"]
    ):
        _emit(anomalies, "DOMAIN_EXPIRATION_SOON", expiration)


def _detect_dns(features: dict, anomalies: list[Anomaly]) -> None:
    """DNS kayıt hacmini yalnızca kaynak kullanılabilir olduğunda analiz eder."""
    if features.get("dns_available") is not True:
        return

    count = features.get("dns_record_count")

    if (
        _is_number(count)
        and count > ANOMALY_THRESHOLDS["dns_record_count"]
    ):
        _emit(anomalies, "DNS_RECORD_VOLUME_HIGH", count)


def _detect_tls(features: dict, anomalies: list[Anomaly]) -> None:
    """TLS sertifikasının geçerlilik durumunu ve süresini analiz eder."""
    if features.get("tls_available") is not True:
        return

    if features.get("ssl_is_expired") is True:
        _emit(anomalies, "TLS_CERTIFICATE_EXPIRED", True)

    if features.get("ssl_not_yet_valid") is True:
        _emit(anomalies, "TLS_CERTIFICATE_NOT_YET_VALID", True)

    validity = features.get("ssl_validity_days")

    if _is_number(validity) and (
        validity < ANOMALY_THRESHOLDS["ssl_short_validity_days"]
        or validity > ANOMALY_THRESHOLDS["ssl_long_validity_days"]
    ):
        _emit(anomalies, "TLS_VALIDITY_UNUSUAL", validity)


def _detect_ct(features: dict, anomalies: list[Anomaly]) -> None:
    """Certificate Transparency verilerindeki hacim ve aktivite yoğunluğunu analiz eder."""
    if features.get("ct_available") is not True:
        return

    thresholds = ANOMALY_THRESHOLDS

    total = features.get("ct_certificate_count")
    recent30 = features.get("ct_recent_30_days_count")
    wildcard = features.get("ct_wildcard_name_count")
    issuers = features.get("ct_unique_issuer_count")

    if _is_number(total) and total > thresholds["ct_certificate_count"]:
        _emit(anomalies, "CT_CERTIFICATE_VOLUME_HIGH", total)

    if (
        _is_number(recent30)
        and recent30 > thresholds["ct_recent_30_days_count"]
    ):
        _emit(anomalies, "CT_RECENT_CERTIFICATE_BURST", recent30)

    # Son 30 gündeki sertifika sayısının toplam içindeki payı hesaplanır.
    if (
        _is_number(recent30)
        and _is_number(total)
        and total > 0
        and recent30 <= total
    ):
        share = recent30 / total

        if share >= thresholds["ct_recent_30d_share"]:
            _emit(
                anomalies,
                "CT_RECENT_ACTIVITY_CONCENTRATED",
                round(share, 4),
                {
                    "recent_30_day_count": recent30,
                    "total_count": total,
                },
            )

    if (
        _is_number(wildcard)
        and wildcard > thresholds["ct_wildcard_name_count"]
    ):
        _emit(anomalies, "CT_WILDCARD_VOLUME_HIGH", wildcard)

    if (
        _is_number(issuers)
        and issuers > thresholds["ct_issuer_count"]
    ):
        _emit(anomalies, "CT_ISSUER_DIVERSITY_HIGH", issuers)

    # Yeni domainlerdeki yoğun sertifika aktivitesi birleşik bir bulgu olarak değerlendirilir.
    age = features.get("domain_age_days")

    if (
        _is_number(age)
        and age < thresholds["new_domain_age_days"]
        and _is_number(recent30)
        and recent30 > thresholds["ct_recent_30_days_count"]
    ):
        _emit(
            anomalies,
            "NEW_DOMAIN_CERTIFICATE_BURST",
            recent30,
            {"domain_age_days": age},
        )


def _calculate_risk_score(anomalies: list[Anomaly]) -> int:
    """İlişkili bulguları gruplayarak genel risk puanını hesaplar."""
    group_scores: dict[str, float] = {}

    for anomaly in anomalies:
        group = anomaly.anomaly_type

        # Aynı gruptaki ilişkili bulgular için yalnızca en yüksek puan kullanılır.
        group_scores[group] = max(
            group_scores.get(group, 0.0),
            float(anomaly.score),
        )

    # Bağımsız bulgu grupları olasılıksal biçimde birleştirilir.
    remaining_probability = 1.0

    for score in group_scores.values():
        remaining_probability *= 1.0 - (score / 100.0)

    return min(100, round((1.0 - remaining_probability) * 100))


def _calculate_confidence(
    features: dict,
) -> tuple[str, float, dict]:
    """Kullanılabilir veri kaynaklarına göre analiz güvenini hesaplar."""
    group_status: dict[str, dict] = {}
    weighted_sum = 0.0
    applicable_weight = 0.0

    for group_name, definition in FEATURE_GROUPS.items():
        source = definition["source"]
        names = definition["features"]

        if source != "always" and features.get(source) is not True:
            group_status[group_name] = {
                "available": False,
                "coverage": None,
                "status": "source_unavailable",
            }
            continue

        present = sum(
            features.get(name) is not None for name in names
        )

        coverage = present / len(names) if names else 0.0
        weight = SOURCE_WEIGHTS[source]

        applicable_weight += weight
        weighted_sum += weight * coverage

        group_status[group_name] = {
            "available": True,
            "coverage": round(coverage, 3),
            "status": "complete" if coverage == 1 else "partial",
        }

    confidence = (
        weighted_sum / applicable_weight if applicable_weight else 0.0
    )

    if confidence >= CONFIDENCE_LEVELS["high"]:
        level = "high"
    elif confidence >= CONFIDENCE_LEVELS["medium"]:
        level = "medium"
    else:
        level = "low"

    return level, round(confidence, 3), group_status


def _get_anomaly_level(score: int) -> str:
    """Sayısal risk puanını risk seviyesine dönüştürür."""
    if score >= 75:
        return "critical"

    if score >= 50:
        return "high"

    if score >= 25:
        return "medium"

    return "low"


def detect_domain_anomalies(feature_result: Any) -> dict:
    """Feature engineering çıktısından domain anomalilerini tespit eder."""
    features, evidence, data_issues, feature_version = _extract_features(
        feature_result
    )

    warnings = _validate_features(features)

    # Sürüm bilgisi olmayan eski tip girdiler işlenebilir; bilinmeyen sürümler reddedilir.
    version_supported = (
        feature_version is None
        or feature_version == SUPPORTED_FEATURE_VERSION
    )

    if feature_version is None:
        # Boş girdi için sürüm uyarısı üretme.
        # Özellik içeren eski girdiler sürüm bilgisi olmadan da işlenebilir,
        # ancak sürüm uyarısı alır.
        if features:
            warnings.append("FEATURE_VERSION_MISSING")
    elif not version_supported:
        warnings.append(
            f"UNSUPPORTED_FEATURE_VERSION:{feature_version}"
        )

    anomalies: list[Anomaly] = []

    if version_supported:
        _detect_structure(features, anomalies)
        _detect_registration(features, anomalies)
        _detect_dns(features, anomalies)
        _detect_tls(features, anomalies)
        _detect_ct(features, anomalies)

    score = _calculate_risk_score(anomalies)

    confidence_level, confidence_score, group_status = (
        _calculate_confidence(features)
    )

    if not version_supported:
        confidence_level = "low"
        confidence_score = 0.0

    # Bilinen özelliklerden ne kadarının mevcut olduğu hesaplanır.
    coverage_fields = (
        set(BOOLEAN_FEATURES)
        | NON_NEGATIVE_NUMERIC_FEATURES
        | SIGNED_NUMERIC_FEATURES
    )

    present_fields = sum(
        features.get(name) is not None for name in coverage_fields
    )

    feature_coverage = (
        round(present_fields / len(coverage_fields), 3)
        if coverage_fields
        else 0.0
    )

    # Veri kalitesi sorunları analiz güvenini azaltır ancak geçerli bulguları silmez.
    if data_issues or warnings:
        confidence_score = round(confidence_score * 0.85, 3)

        if confidence_score < CONFIDENCE_LEVELS["medium"]:
            confidence_level = "low"
        elif confidence_score < CONFIDENCE_LEVELS["high"]:
            confidence_level = "medium"

    summary = (
        f"{len(anomalies)} anomaly detected; "
        f"risk score {score}/100; confidence {confidence_level}."
    )

    return {
        "anomaly_score": score,
        "anomaly_level": _get_anomaly_level(score),
        "has_anomalies": bool(anomalies),
        "anomaly_count": len(anomalies),
        "summary": summary,
        "anomalies": [item.to_dict() for item in anomalies],
        "analysis_confidence": confidence_level,
        "confidence_score": confidence_score,
        "feature_coverage": feature_coverage,
        "feature_group_status": group_status,
        "data_quality_issues": data_issues,
        "validation_warnings": warnings,
        "feature_version": feature_version,
        "detector_version": ANOMALY_DETECTOR_VERSION,
    }
