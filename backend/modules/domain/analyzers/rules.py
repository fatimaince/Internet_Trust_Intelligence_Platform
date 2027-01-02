
"""Domain analiz algoritmasının kural değerlendirme modülü."""

from collections.abc import Mapping
from typing import Any

from modules.domain.analyzers.config import (
    EXPIRATION_CRITICAL_DAYS,
    EXPIRATION_WARNING_DAYS,
    MIN_NAMESERVER_COUNT,
    NEW_DOMAIN_DAYS,
    RULE_SCORES,
    YOUNG_DOMAIN_DAYS,
)
from modules.domain.analyzers.findings import Finding


def _is_valid_number(value: Any) -> bool:
    """Bool olmayan, sonlu ve sayısal değerleri doğrular."""
    import math

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False

    try:
        return math.isfinite(value)
    except (OverflowError, TypeError, ValueError):
        return False


def _create_finding(
    code: str,
    title: str,
    description: str,
    severity: str,
    recommendation: str,
    evidence: dict[str, Any],
) -> Finding:
    """Yapılandırılmış bir analiz bulgusu oluşturur."""
    return Finding(
        code=code,
        title=title,
        description=description,
        severity=severity,
        score=RULE_SCORES[code],
        evidence=evidence,
        recommendation=recommendation,
    )


def evaluate_domain_rules(
    features: Mapping[str, Any],
) -> list[Finding]:
    """Domain özelliklerini analiz ederek risk bulgularını oluşturur."""
    if not isinstance(features, Mapping):
        raise TypeError("features bir sözlük veya Mapping olmalıdır.")

    findings: list[Finding] = []

    # -----------------------------------------------------
    # DOMAIN AGE ANALYSIS
    # -----------------------------------------------------

    age = features.get("domain_age_days")

    if _is_valid_number(age) and age >= 0:
        if age <= NEW_DOMAIN_DAYS:
            findings.append(
                _create_finding(
                    code="DOMAIN_RECENTLY_REGISTERED",
                    title="Recently Registered Domain",
                    description=(
                        "Domain yakın zamanda kaydedilmiştir. "
                        "Yeni domainler kötüye kullanım açısından "
                        "daha dikkatli değerlendirilmelidir."
                    ),
                    severity="high",
                    recommendation=(
                        "Domain'in geçmişini ve güvenilirliğini "
                        "ek kaynaklardan doğrulayın."
                    ),
                    evidence={"domain_age_days": age},
                )
            )

        elif age <= YOUNG_DOMAIN_DAYS:
            findings.append(
                _create_finding(
                    code="DOMAIN_YOUNG",
                    title="Young Domain",
                    description=(
                        "Domain henüz sınırlı bir kayıt geçmişine sahiptir."
                    ),
                    severity="medium",
                    recommendation=(
                        "Domain'in itibarını ve kullanım geçmişini "
                        "düzenli olarak kontrol edin."
                    ),
                    evidence={"domain_age_days": age},
                )
            )

    # -----------------------------------------------------
    # DOMAIN EXPIRATION ANALYSIS
    # -----------------------------------------------------

    expiration = features.get("days_until_expiration")

    if _is_valid_number(expiration):
        if expiration < 0:
            findings.append(
                _create_finding(
                    code="DOMAIN_EXPIRED",
                    title="Expired Domain",
                    description=(
                        "Domain kayıt süresi sona ermiştir."
                    ),
                    severity="critical",
                    recommendation=(
                        "Domain kayıt durumunu doğrulayın ve "
                        "gerekiyorsa yenileme işlemini gerçekleştirin."
                    ),
                    evidence={"days_until_expiration": expiration},
                )
            )

        elif expiration <= EXPIRATION_CRITICAL_DAYS:
            findings.append(
                _create_finding(
                    code="DOMAIN_EXPIRING_SOON",
                    title="Domain Expiring Soon",
                    description=(
                        "Domain'in kayıt süresi kritik düzeyde "
                        "yaklaşmıştır."
                    ),
                    severity="high",
                    recommendation=(
                        "Domain'in kayıt süresini uzatın."
                    ),
                    evidence={"days_until_expiration": expiration},
                )
            )

        elif expiration <= EXPIRATION_WARNING_DAYS:
            findings.append(
                _create_finding(
                    code="DOMAIN_EXPIRING_WARNING",
                    title="Domain Expiration Warning",
                    description=(
                        "Domain'in kayıt süresi yakında sona erecektir."
                    ),
                    severity="medium",
                    recommendation=(
                        "Domain yenileme tarihini takip edin."
                    ),
                    evidence={"days_until_expiration": expiration},
                )
            )

    # -----------------------------------------------------
    # DNS ANALYSIS
    # -----------------------------------------------------

    nameserver_count = features.get(
        "nameserver_count",
        features.get("dns_ns_record_count"),
    )

    if (
        _is_valid_number(nameserver_count)
        and nameserver_count >= 0
    ):
        if nameserver_count == 0:
            findings.append(
                _create_finding(
                    code="DNS_NO_NAMESERVERS",
                    title="No Nameservers Found",
                    description=(
                        "Domain için herhangi bir nameserver "
                        "tespit edilmemiştir."
                    ),
                    severity="high",
                    recommendation=(
                        "Domain'in DNS yapılandırmasını kontrol edin."
                    ),
                    evidence={"nameserver_count": nameserver_count},
                )
            )

        elif 0 < nameserver_count < MIN_NAMESERVER_COUNT:
            findings.append(
                _create_finding(
                    code="DNS_SINGLE_NAMESERVER",
                    title="Insufficient Nameservers",
                    description=(
                        "Domain için beklenen minimum nameserver "
                        "sayısından daha az kayıt bulunmaktadır."
                    ),
                    severity="medium",
                    recommendation=(
                        "DNS sürekliliği için ek nameserver "
                        "kullanmayı değerlendirin."
                    ),
                    evidence={"nameserver_count": nameserver_count},
                )
            )

    # -----------------------------------------------------
    # SSL/TLS ANALYSIS
    # -----------------------------------------------------

    # Yeni Feature Engineering alanları önceliklidir.
    # Eski alan adları mevcut testler ve geriye dönük uyumluluk
    # için desteklenmeye devam eder.
    ssl_valid = features.get("ssl_valid")
    ssl_expired = features.get(
        "ssl_is_expired",
        features.get("ssl_expired"),
    )
    ssl_not_yet_valid = features.get("ssl_not_yet_valid")

    if ssl_expired is True:
        findings.append(
            _create_finding(
                code="SSL_CERTIFICATE_EXPIRED",
                title="Expired SSL Certificate",
                description=(
                    "Domain'in SSL/TLS sertifikasının süresi dolmuştur."
                ),
                severity="critical",
                recommendation="Geçerli bir SSL/TLS sertifikası yükleyin.",
                evidence={
                    "ssl_valid": ssl_valid,
                    "ssl_is_expired": ssl_expired,
                },
            )
        )

    elif ssl_valid is False or ssl_not_yet_valid is True:
        findings.append(
            _create_finding(
                code="SSL_CERTIFICATE_INVALID",
                title="Invalid SSL Certificate",
                description=(
                    "Domain'in SSL/TLS sertifikası geçerli değildir "
                    "veya henüz geçerlilik tarihi başlamamıştır."
                ),
                severity="high",
                recommendation=(
                    "Sertifika zincirini, alan adı eşleşmesini ve "
                    "sertifika geçerlilik tarihlerini kontrol edin."
                ),
                evidence={
                    "ssl_valid": ssl_valid,
                    "ssl_is_expired": ssl_expired,
                    "ssl_not_yet_valid": ssl_not_yet_valid,
                },
            )
        )

    else:
        certificate_days = features.get(
            "ssl_days_remaining",
            features.get("certificate_days_remaining"),
        )

        if (
            _is_valid_number(certificate_days)
            and certificate_days >= 0
            and certificate_days <= EXPIRATION_WARNING_DAYS
        ):
            findings.append(
                _create_finding(
                    code="SSL_CERTIFICATE_EXPIRING_SOON",
                    title="SSL Certificate Expiring Soon",
                    description=(
                        "SSL/TLS sertifikasının geçerlilik süresi "
                        "yakında sona erecektir."
                    ),
                    severity="medium",
                    recommendation=(
                        "Sertifika süresi dolmadan yenileme işlemini "
                        "gerçekleştirin."
                    ),
                    evidence={
                        "ssl_days_remaining": certificate_days,
                    },
                )
            )

    # -----------------------------------------------------
    # DNSSEC ANALYSIS
    # -----------------------------------------------------

    dnssec_enabled = features.get("dnssec_enabled")

    if dnssec_enabled is False:
        findings.append(
            _create_finding(
                code="DNSSEC_DISABLED",
                title="DNSSEC Disabled",
                description=(
                    "Domain için DNSSEC etkin değildir. "
                    "Bu durum DNS yanıtlarının doğrulanmasını "
                    "sınırlayabilir."
                ),
                severity="low",
                recommendation=(
                    "DNS sağlayıcınız destekliyorsa DNSSEC "
                    "etkinleştirmeyi değerlendirin."
                ),
                evidence={"dnssec_enabled": dnssec_enabled},
            )
        )

    return findings
