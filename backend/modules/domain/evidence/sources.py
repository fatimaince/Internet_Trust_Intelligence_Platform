
"""Domain Evidence kaynak kataloğu ve bulgu-kaynak eşleştirmeleri.

Bu modül:
- Domain veri sağlayıcılarını tanımlar.
- Kaynak metadata bilgilerini merkezi olarak tutar.
- Analyzer bulgularını ilgili veri kaynaklarıyla eşleştirir.
- Evidence Builder için kaynak ve feature ilişkilerini sağlar.

Bu modül veri toplamaz ve harici servislere istek göndermez.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final


# ============================================================
# SOURCE IDENTIFIERS
# ============================================================

RDAP: Final[str] = "rdap"
DNS: Final[str] = "dns"
TLS: Final[str] = "tls"
CERTIFICATE_TRANSPARENCY: Final[str] = "certificate_transparency"


SUPPORTED_SOURCE_CODES: Final[frozenset[str]] = frozenset({
    RDAP,
    DNS,
    TLS,
    CERTIFICATE_TRANSPARENCY,
})


# ============================================================
# SOURCE DEFINITIONS
# ============================================================

@dataclass(frozen=True, slots=True)
class EvidenceSource:
    """Domain evidence kaynağının metadata bilgisi."""

    code: str
    name: str
    description: str
    provider_module: str
    raw_data_section: str | None
    external: bool = True


SOURCE_DEFINITIONS: Final[tuple[EvidenceSource, ...]] = (
    EvidenceSource(
        code=RDAP,
        name="Registration Data Access Protocol",
        description=(
            "Domain kayıt tarihi, bitiş tarihi, registrar ve "
            "domain yaşı bilgilerini sağlar."
        ),
        provider_module="modules.domain.providers.rdap",
        raw_data_section="rdap",
    ),
    EvidenceSource(
        code=DNS,
        name="Domain Name System",
        description=(
            "Domain için A, AAAA, NS, MX, TXT ve DS kayıtlarını sağlar."
        ),
        provider_module="modules.domain.providers.dns",
        raw_data_section="dns",
    ),
    EvidenceSource(
        code=TLS,
        name="Transport Layer Security",
        description=(
            "Domain TLS sertifikasının issuer, başlangıç ve "
            "bitiş tarihlerini sağlar."
        ),
        provider_module="modules.domain.providers.tls",
        raw_data_section="tls",
    ),
    EvidenceSource(
        code=CERTIFICATE_TRANSPARENCY,
        name="Certificate Transparency",
        description=(
            "Domain ile ilişkili herkese açık sertifika kayıtlarını "
            "ve sertifika geçmişini sağlar."
        ),
        provider_module=(
            "modules.domain.providers.certificate_transparency"
        ),
        raw_data_section=None,
    ),
)


SOURCE_BY_CODE: Final[dict[str, EvidenceSource]] = {
    source.code: source
    for source in SOURCE_DEFINITIONS
}


# ============================================================
# FEATURE SOURCE MAPPING
# ============================================================

# Bu eşleştirme feature_engineering.py içindeki gerçek
# FEATURE_COLUMNS ve kaynak veri alanlarına göre hazırlanmıştır.
#
# CT özellikleri collector çıktısındaki
# certificate_transparency["certificates"] verisinden üretilir.
#
# Lexical özellikler (domain_length, is_idn vb.) doğrudan
# domain hedefinden hesaplandığından harici kaynak gerektirmez.

FEATURE_SOURCE_MAP: Final[dict[str, str]] = {
    # RDAP
    "domain_age_days": RDAP,
    "days_until_expiration": RDAP,
    "is_expired": RDAP,
    "rdap_available": RDAP,

    # DNS
    "dns_available": DNS,
    "dns_record_count": DNS,
    "dns_a_record_count": DNS,
    "dns_aaaa_record_count": DNS,
    "dns_ns_record_count": DNS,
    "dns_mx_record_count": DNS,
    "dns_txt_record_count": DNS,
    "dns_ds_record_count": DNS,
    "dnssec_enabled": DNS,
    "has_mx_record": DNS,
    "has_ns_record": DNS,
    "has_spf": DNS,

    # TLS
    "tls_available": TLS,
    "ssl_days_remaining": TLS,
    "ssl_is_expired": TLS,
    "ssl_not_yet_valid": TLS,
    "ssl_validity_days": TLS,
    "ssl_days_since_activation": TLS,

    # Certificate Transparency
    "ct_available": CERTIFICATE_TRANSPARENCY,
    "ct_certificate_count": CERTIFICATE_TRANSPARENCY,
    "ct_unique_issuer_count": CERTIFICATE_TRANSPARENCY,
    "ct_latest_certificate_age_days": CERTIFICATE_TRANSPARENCY,
    "ct_oldest_certificate_age_days": CERTIFICATE_TRANSPARENCY,
    "ct_recent_30_days_count": CERTIFICATE_TRANSPARENCY,
    "ct_recent_90_days_count": CERTIFICATE_TRANSPARENCY,
    "ct_wildcard_name_count": CERTIFICATE_TRANSPARENCY,
    "ct_unique_name_count": CERTIFICATE_TRANSPARENCY,
}


# ============================================================
# FINDING SOURCE MAPPING
# ============================================================

# Bu kodlar mevcut backend/modules/domain/analyzers/rules.py
# içindeki evaluate_domain_rules() fonksiyonuna dayanmaktadır.

FINDING_SOURCE_MAP: Final[dict[str, tuple[str, ...]]] = {
    # Domain registration
    "DOMAIN_RECENTLY_REGISTERED": (RDAP,),
    "DOMAIN_YOUNG": (RDAP,),
    "DOMAIN_EXPIRED": (RDAP,),
    "DOMAIN_EXPIRING_SOON": (RDAP,),
    "DOMAIN_EXPIRING_WARNING": (RDAP,),

    # DNS
    "DNS_NO_NAMESERVERS": (DNS,),
    "DNS_SINGLE_NAMESERVER": (DNS,),
    "DNSSEC_DISABLED": (DNS,),

    # SSL/TLS
    "SSL_CERTIFICATE_EXPIRED": (TLS,),
    "SSL_CERTIFICATE_INVALID": (TLS,),
    "SSL_CERTIFICATE_EXPIRING_SOON": (TLS,),
}


# ============================================================
# SOURCE FIELD MAPPING
# ============================================================

# Evidence Builder'ın kaynak verisinde ilgili alanı bulabilmesi için
# kullanılan gerçek raw_data yolları.

SOURCE_FIELD_MAP: Final[dict[str, dict[str, str]]] = {
    RDAP: {
        "domain_age_days": "rdap.domain_age_days",
        "registration_date": "rdap.registration_date",
        "expiration_date": "rdap.expiration_date",
        "registrar": "rdap.registrar",
    },

    DNS: {
        "A": "dns.A",
        "AAAA": "dns.AAAA",
        "NS": "dns.NS",
        "MX": "dns.MX",
        "TXT": "dns.TXT",
        "DS": "dns.DS",
    },

    TLS: {
        "issuer": "tls.issuer",
        "valid_from": "tls.valid_from",
        "valid_to": "tls.valid_to",
    },

    CERTIFICATE_TRANSPARENCY: {
        "certificates": "certificate_transparency.certificates",
    },
}


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def get_source(source_code: str) -> EvidenceSource:
    """Kaynak koduna göre kaynak metadata bilgisini döndürür."""

    if not isinstance(source_code, str):
        raise TypeError("source_code metin olmalıdır.")

    source = SOURCE_BY_CODE.get(source_code)

    if source is None:
        raise ValueError(
            f"Desteklenmeyen Domain evidence kaynağı: {source_code}"
        )

    return source


def get_finding_sources(
    finding_code: str,
) -> tuple[str, ...]:
    """Bir Analyzer bulgusunun ilişkili kaynaklarını döndürür."""

    if not isinstance(finding_code, str) or not finding_code.strip():
        raise ValueError(
            "finding_code boş olmayan bir metin olmalıdır."
        )

    return FINDING_SOURCE_MAP.get(
        finding_code,
        (),
    )


def get_feature_source(
    feature_name: str,
) -> str | None:
    """Feature'ın hangi kaynaktan geldiğini döndürür."""

    if not isinstance(feature_name, str):
        raise TypeError("feature_name metin olmalıdır.")

    return FEATURE_SOURCE_MAP.get(feature_name)


def get_source_field(
    source_code: str,
    field_name: str,
) -> str | None:
    """Kaynağın belirli alanının raw_data yolunu döndürür."""

    if not isinstance(field_name, str):
        raise TypeError("field_name metin olmalıdır.")

    source = get_source(source_code)

    return SOURCE_FIELD_MAP.get(source.code, {}).get(field_name)


def validate_source_configuration() -> None:
    """Kaynak ve eşleştirme tanımlarının tutarlılığını kontrol eder."""

    codes = [source.code for source in SOURCE_DEFINITIONS]

    if len(codes) != len(set(codes)):
        raise ValueError(
            "SOURCE_DEFINITIONS içinde yinelenen kaynak kodu var."
        )

    if set(codes) != set(SUPPORTED_SOURCE_CODES):
        raise ValueError(
            "Kaynak tanımları ve desteklenen kaynak kodları eşleşmiyor."
        )

    for feature_name, source_code in FEATURE_SOURCE_MAP.items():
        if not feature_name.strip():
            raise ValueError("Boş feature adı bulundu.")

        if source_code not in SUPPORTED_SOURCE_CODES:
            raise ValueError(
                f"{feature_name} için geçersiz kaynak: {source_code}"
            )

    for finding_code, source_codes in FINDING_SOURCE_MAP.items():
        if not finding_code.strip():
            raise ValueError("Boş finding kodu bulundu.")

        if not source_codes:
            raise ValueError(
                f"{finding_code} için kaynak tanımlanmamış."
            )

        if len(source_codes) != len(set(source_codes)):
            raise ValueError(
                f"{finding_code} için yinelenen kaynak tanımı var."
            )

        for source_code in source_codes:
            if source_code not in SUPPORTED_SOURCE_CODES:
                raise ValueError(
                    f"{finding_code} için geçersiz kaynak: {source_code}"
                )

    for source_code, fields in SOURCE_FIELD_MAP.items():
        if source_code not in SUPPORTED_SOURCE_CODES:
            raise ValueError(
                f"Alan eşleştirmesinde geçersiz kaynak: {source_code}"
            )

        if not isinstance(fields, dict):
            raise TypeError(
                f"{source_code} alan eşleştirmesi dictionary olmalıdır."
            )

        for field_name, path in fields.items():
            if not field_name.strip() or not path.strip():
                raise ValueError(
                    f"{source_code} için boş alan eşleştirmesi bulundu."
                )


# Modül import edildiğinde sabit konfigürasyonun temel tutarlılığını
# kontrol eder. Harici bağlantı veya veri toplama yapmaz.
validate_source_configuration()
