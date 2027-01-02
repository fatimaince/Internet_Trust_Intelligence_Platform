
"""Domain analiz algoritmasının merkezi yapılandırma dosyası."""

# ---------------------------------------------------------
# VERSIONS
# ---------------------------------------------------------

ANALYZER_VERSION = "1.1.0"
FEATURE_VERSION = "3"


# ---------------------------------------------------------
# RISK CONFIGURATION
# ---------------------------------------------------------

MAX_RISK_SCORE = 100

RISK_LEVELS = {
    "low": (0, 24),
    "medium": (25, 49),
    "high": (50, 74),
    "critical": (75, 100),
}

RISK_LEVEL_ORDER = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


# ---------------------------------------------------------
# FINDING SEVERITY
# ---------------------------------------------------------

VALID_SEVERITIES = {
    "info",
    "low",
    "medium",
    "high",
    "critical",
}

SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


# ---------------------------------------------------------
# DOMAIN ANALYSIS THRESHOLDS
# ---------------------------------------------------------

# Domain yaşına göre değerlendirme (gün)
NEW_DOMAIN_DAYS = 30
YOUNG_DOMAIN_DAYS = 180

# Domain bitiş tarihine kalan süre (gün)
EXPIRATION_WARNING_DAYS = 30
EXPIRATION_CRITICAL_DAYS = 7

# DNS kayıtları için beklenen minimum kayıt sayısı
MIN_NAMESERVER_COUNT = 2


# ---------------------------------------------------------
# RISK SCORES
# ---------------------------------------------------------

RULE_SCORES = {
    "DOMAIN_RECENTLY_REGISTERED": 25,
    "DOMAIN_YOUNG": 15,
    "DOMAIN_EXPIRED": 100,
    "DOMAIN_EXPIRING_SOON": 30,
    "DOMAIN_EXPIRING_WARNING": 15,
    "DNS_NO_NAMESERVERS": 25,
    "DNS_SINGLE_NAMESERVER": 10,
    "SSL_CERTIFICATE_EXPIRED": 100,
    "SSL_CERTIFICATE_EXPIRING_SOON": 25,
    "SSL_CERTIFICATE_INVALID": 60,
    "DNSSEC_DISABLED": 10,
}


# ---------------------------------------------------------
# SOURCE COVERAGE WEIGHTS
# ---------------------------------------------------------

SOURCE_WEIGHTS = {
    "rdap_available": 0.30,
    "dns_available": 0.25,
    "tls_available": 0.25,
    "ct_available": 0.20,
}


# ---------------------------------------------------------
# ANALYSIS CONFIDENCE
# ---------------------------------------------------------

CONFIDENCE_THRESHOLDS = {
    "high": 0.80,
    "medium": 0.50,
}


# ---------------------------------------------------------
# FEATURE VALIDATION
# ---------------------------------------------------------

BOOLEAN_FEATURES = {
    "dnssec_enabled",
    # Legacy SSL fields
    "ssl_valid",
    "ssl_expired",
    # Current Feature Engineering SSL fields
    "ssl_is_expired",
    "ssl_not_yet_valid",
    # Source availability
    "rdap_available",
    "dns_available",
    "tls_available",
    "ct_available",
}

NON_NEGATIVE_NUMERIC_FEATURES = {
    "domain_age_days",
    "days_until_expiration",
    "nameserver_count",
    "dns_ns_record_count",
    "dns_record_count",
    # Legacy SSL field
    "certificate_days_remaining",
    # Current Feature Engineering SSL fields
    "ssl_days_remaining",
    "ssl_days_since_activation",
}

SIGNED_NUMERIC_FEATURES = {
    "ssl_validity_days",
}
