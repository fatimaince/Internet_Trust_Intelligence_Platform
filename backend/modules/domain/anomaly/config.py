"""Domain anomali tespit modülünün yapılandırma ayarları."""

ANOMALY_DETECTOR_VERSION = "1.0.0"
SUPPORTED_FEATURE_VERSION = "3"

MIN_ANOMALY_SCORE = 0
MAX_ANOMALY_SCORE = 100

VALID_SEVERITIES = {"low", "medium", "high", "critical"}

VALID_DETECTION_METHODS = {
    "rule_based",
    "combined_rule",
    "ratio_analysis",
    "consistency_check",
}

# Bu eşikler başlangıç değerleridir; gerçek ve etiketlenmiş verilerle kalibre edilmelidir.
ANOMALY_THRESHOLDS = {
    "domain_length": 50,
    "registered_domain_entropy": 3.5,
    "subdomain_depth": 4,
    "new_domain_age_days": 30,
    "ct_certificate_count": 50,
    "ct_recent_30_days_count": 20,
    "ct_recent_90_days_count": 35,
    "ct_recent_30d_share": 0.60,
    "ct_recent_90d_share": 0.80,
    "ct_wildcard_name_count": 10,
    "ct_issuer_count": 20,
    "dns_record_count": 30,
    "ssl_short_validity_days": 30,
    "ssl_long_validity_days": 398,
    "expiration_soon_days": 14,
}


# Aynı davranıştan kaynaklanan bulguların toplam risk puanını gereksiz artırmasını önlemek için gruplar kullanılır.
ANOMALY_RULES = {
    "DOMAIN_UNUSUALLY_LONG": {
        "title": "Unusually long domain",
        "description": "The domain name is unusually long.",
        "feature": "domain_length",
        "severity": "medium",
        "score": 20,
        "method": "rule_based",
        "group": "domain_structure",
        "recommendation": "Review the domain name and verify that it belongs to the expected organization.",
    },
    "DOMAIN_HIGH_ENTROPY": {
        "title": "High domain entropy",
        "description": "The registered domain label has unusually high character entropy.",
        "feature": "registered_domain_entropy",
        "severity": "high",
        "score": 25,
        "method": "rule_based",
        "group": "domain_structure",
        "recommendation": "Inspect the domain for random-looking or algorithmically generated naming.",
    },
    "DOMAIN_DEEP_SUBDOMAIN": {
        "title": "Deep subdomain hierarchy",
        "description": "The domain contains an unusually deep subdomain hierarchy.",
        "feature": "subdomain_depth",
        "severity": "medium",
        "score": 20,
        "method": "rule_based",
        "group": "domain_structure",
        "recommendation": "Verify each subdomain component and its relationship to the registered domain.",
    },
    "IDN_HIGH_ENTROPY_COMBINATION": {
        "title": "IDN with high entropy",
        "description": "An internationalized domain name also has unusually high entropy.",
        "feature": "is_idn",
        "severity": "high",
        "score": 30,
        "method": "combined_rule",
        "group": "domain_structure",
        "recommendation": "Check the Unicode and punycode forms for deceptive or unexpected characters.",
    },
    "DEEP_SUBDOMAIN_HIGH_ENTROPY": {
        "title": "Deep and high-entropy domain",
        "description": "A deep subdomain hierarchy is combined with a high-entropy registered label.",
        "feature": "subdomain_depth",
        "severity": "high",
        "score": 30,
        "method": "combined_rule",
        "group": "domain_structure",
        "recommendation": "Investigate the full hostname and verify the legitimacy of its subdomain structure.",
    },
    "NEW_DOMAIN": {
        "title": "Recently registered domain",
        "description": "The domain was registered recently.",
        "feature": "domain_age_days",
        "severity": "medium",
        "score": 15,
        "method": "rule_based",
        "group": "registration",
        "recommendation": "Treat the domain cautiously until its ownership and purpose are verified.",
    },
    "NEW_DOMAIN_CERTIFICATE_BURST": {
        "title": "New domain with certificate burst",
        "description": "A recently registered domain has unusually high recent certificate activity.",
        "feature": "ct_recent_30_days_count",
        "severity": "high",
        "score": 35,
        "method": "combined_rule",
        "group": "certificate_activity",
        "recommendation": "Review certificate names, issuance timing, and domain ownership.",
    },
    "DOMAIN_EXPIRATION_SOON": {
        "title": "Domain expiration approaching",
        "description": "The domain registration is close to expiration.",
        "feature": "days_until_expiration",
        "severity": "low",
        "score": 10,
        "method": "rule_based",
        "group": "registration",
        "recommendation": "Confirm that the domain renewal is expected and properly managed.",
    },
    "CT_CERTIFICATE_VOLUME_HIGH": {
        "title": "High certificate volume",
        "description": "The domain has an unusually high number of observed certificates.",
        "feature": "ct_certificate_count",
        "severity": "medium",
        "score": 15,
        "method": "rule_based",
        "group": "certificate_activity",
        "recommendation": "Review certificate history and associated hostnames.",
    },
    "CT_RECENT_CERTIFICATE_BURST": {
        "title": "Recent certificate burst",
        "description": "A high number of certificates were observed in the recent 30-day window.",
        "feature": "ct_recent_30_days_count",
        "severity": "high",
        "score": 25,
        "method": "rule_based",
        "group": "certificate_activity",
        "recommendation": "Inspect recently observed certificate names and issuance patterns.",
    },
    "CT_RECENT_ACTIVITY_CONCENTRATED": {
        "title": "Certificate activity concentrated recently",
        "description": "A large share of observed certificates falls within the recent 30-day window.",
        "feature": "ct_recent_30_days_count",
        "severity": "high",
        "score": 20,
        "method": "ratio_analysis",
        "group": "certificate_activity",
        "recommendation": "Check whether the recent certificate activity is expected for this domain.",
    },
    "CT_WILDCARD_VOLUME_HIGH": {
        "title": "High wildcard certificate-name volume",
        "description": "Many wildcard names were observed in certificate transparency data.",
        "feature": "ct_wildcard_name_count",
        "severity": "medium",
        "score": 15,
        "method": "rule_based",
        "group": "certificate_activity",
        "recommendation": "Review wildcard certificate scope and the associated infrastructure.",
    },
    "CT_ISSUER_DIVERSITY_HIGH": {
        "title": "High certificate issuer diversity",
        "description": "The observed certificates have an unusually high number of distinct issuers.",
        "feature": "ct_unique_issuer_count",
        "severity": "low",
        "score": 10,
        "method": "rule_based",
        "group": "certificate_activity",
        "recommendation": "Review issuer diversity in the context of the domain's expected certificate lifecycle.",
    },
    "DNS_RECORD_VOLUME_HIGH": {
        "title": "High DNS record volume",
        "description": "The domain has an unusually high number of DNS records.",
        "feature": "dns_record_count",
        "severity": "low",
        "score": 10,
        "method": "rule_based",
        "group": "dns",
        "recommendation": "Review DNS records for unexpected or unnecessary entries.",
    },
    "TLS_CERTIFICATE_EXPIRED": {
        "title": "TLS certificate expired",
        "description": "The TLS certificate is reported as expired.",
        "feature": "ssl_is_expired",
        "severity": "high",
        "score": 30,
        "method": "rule_based",
        "group": "tls",
        "recommendation": "Renew the certificate and verify that the served certificate is current.",
    },
    "TLS_CERTIFICATE_NOT_YET_VALID": {
        "title": "TLS certificate not yet valid",
        "description": "The TLS certificate is reported as not yet valid.",
        "feature": "ssl_not_yet_valid",
        "severity": "high",
        "score": 30,
        "method": "rule_based",
        "group": "tls",
        "recommendation": "Check certificate validity dates and system clock configuration.",
    },
    "TLS_VALIDITY_UNUSUAL": {
        "title": "Unusual TLS certificate validity period",
        "description": "The certificate validity period is outside the configured expected range.",
        "feature": "ssl_validity_days",
        "severity": "medium",
        "score": 15,
        "method": "rule_based",
        "group": "tls",
        "recommendation": "Verify the certificate's validity dates and issuance context.",
    },
}

# Testler ve raporlama için anomali kodlarının skor eşlemesi.
# Skorlar ANOMALY_RULES içindeki değerlerden alınır.
ANOMALY_SCORES = {
    code: rule["score"]
    for code, rule in ANOMALY_RULES.items()
}

BOOLEAN_FEATURES = {
    "is_idn",
    "is_expired",
    "rdap_available",
    "dns_available",
    "tls_available",
    "ct_available",
    "ssl_is_expired",
    "ssl_not_yet_valid",
    "has_mx_record",
    "has_ns_record",
    "has_spf",
}

# Süresi geçmiş domain ve sertifikalarda kalan gün sayısı negatif olabilir.
SIGNED_NUMERIC_FEATURES = {
    "days_until_expiration",
    "ssl_days_remaining",
}

NON_NEGATIVE_NUMERIC_FEATURES = {
    "domain_age_days",
    "domain_length",
    "domain_label_count",
    "subdomain_depth",
    "registered_domain_length",
    "registered_domain_entropy",
    "ssl_validity_days",
    "ssl_days_since_activation",
    "dns_record_count",
    "dns_a_record_count",
    "dns_aaaa_record_count",
    "dns_ns_record_count",
    "dns_mx_record_count",
    "dns_txt_record_count",
    "ct_certificate_count",
    "ct_unique_issuer_count",
    "ct_latest_certificate_age_days",
    "ct_oldest_certificate_age_days",
    "ct_recent_30_days_count",
    "ct_recent_90_days_count",
    "ct_wildcard_name_count",
    "ct_unique_name_count",
}

INTEGER_FEATURES = {
    "domain_length",
    "domain_label_count",
    "subdomain_depth",
    "registered_domain_length",
    "dns_record_count",
    "dns_a_record_count",
    "dns_aaaa_record_count",
    "dns_ns_record_count",
    "dns_mx_record_count",
    "dns_txt_record_count",
    "ct_certificate_count",
    "ct_unique_issuer_count",
    "ct_recent_30_days_count",
    "ct_recent_90_days_count",
    "ct_wildcard_name_count",
    "ct_unique_name_count",
}

# Her özellik grubu, ilgili veri kaynağının kullanılabilirliğine göre değerlendirilir.
FEATURE_GROUPS = {
    "domain_structure": {
        "source": "always",
        "features": (
            "domain_length",
            "registered_domain_entropy",
            "subdomain_depth",
            "is_idn",
        ),
    },
    "registration": {
        "source": "rdap_available",
        "features": (
            "domain_age_days",
            "days_until_expiration",
            "is_expired",
        ),
    },
    "dns": {
        "source": "dns_available",
        "features": (
            "dns_record_count",
            "dns_a_record_count",
            "dns_aaaa_record_count",
            "dns_ns_record_count",
            "dns_mx_record_count",
            "dns_txt_record_count",
        ),
    },
    "tls": {
        "source": "tls_available",
        "features": (
            "ssl_days_remaining",
            "ssl_is_expired",
            "ssl_not_yet_valid",
            "ssl_validity_days",
        ),
    },
    "certificate_transparency": {
        "source": "ct_available",
        "features": (
            "ct_certificate_count",
            "ct_unique_issuer_count",
            "ct_recent_30_days_count",
            "ct_recent_90_days_count",
            "ct_wildcard_name_count",
            "ct_unique_name_count",
        ),
    },
}

SOURCE_WEIGHTS = {
    "rdap_available": 0.20,
    "dns_available": 0.15,
    "tls_available": 0.20,
    "ct_available": 0.25,
    "always": 0.20,
}

CONFIDENCE_LEVELS = {
    "high": 0.80,
    "medium": 0.50,
}
