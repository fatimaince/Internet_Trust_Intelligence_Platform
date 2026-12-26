"""Domain Risk Scoring yapılandırması."""

SCORE_MODEL_VERSION = "2.0.0"

MIN_RISK_SCORE = 0.0
MAX_RISK_SCORE = 100.0

# Analyzer ile aynı risk eşikleri.
RISK_LEVEL_BOUNDS = {
    "medium": 25.0,
    "high": 50.0,
    "critical": 75.0,
}

VALID_ASSESSMENT_STATUSES = {
    "assessed",
    "partial",
    "not_assessable",
}

SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

# Aynı kanıta dayanan ilişkili bulguların çift sayılmasını önler.
CORRELATION_GROUPS = {
    "domain_age": (
        "DOMAIN_RECENTLY_REGISTERED",
        "DOMAIN_YOUNG",
    ),
    "domain_expiration": (
        "DOMAIN_EXPIRED",
        "DOMAIN_EXPIRING_SOON",
        "DOMAIN_EXPIRING_WARNING",
    ),
    "dns_nameservers": (
        "DNS_NO_NAMESERVERS",
        "DNS_SINGLE_NAMESERVER",
    ),
    "ssl_certificate": (
        "SSL_CERTIFICATE_EXPIRED",
        "SSL_CERTIFICATE_INVALID",
        "SSL_CERTIFICATE_EXPIRING_SOON",
    ),
}

KNOWN_FINDING_CODES = {
    "DOMAIN_RECENTLY_REGISTERED",
    "DOMAIN_YOUNG",
    "DOMAIN_EXPIRED",
    "DOMAIN_EXPIRING_SOON",
    "DOMAIN_EXPIRING_WARNING",
    "DNS_NO_NAMESERVERS",
    "DNS_SINGLE_NAMESERVER",
    "SSL_CERTIFICATE_EXPIRED",
    "SSL_CERTIFICATE_EXPIRING_SOON",
    "SSL_CERTIFICATE_INVALID",
    "DNSSEC_DISABLED",
}

NO_FINDINGS_NOTE = (
    "Analiz tamamlandı ancak risk bulgusu tespit edilmedi. "
    "Bu sonuç domain'in kesin olarak güvenli olduğunu kanıtlamaz."
)

NOT_ASSESSABLE_NOTE = (
    "Yeterli geçerli analiz verisi bulunmadığından "
    "Domain risk skoru hesaplanamadı."
)
