"""Domain girdilerini doğrulayan ve standart biçime dönüştüren yardımcılar."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable
from urllib.parse import urlsplit

try:
    import idna
except ImportError:  # Daha sınırlı yerleşik IDNA codec'i yedek olarak kullanılır.
    idna = None

try:
    import tldextract
except ImportError:
    tldextract = None


MAX_INPUT_LENGTH = 2048
MAX_DOMAIN_LENGTH = 253
MAX_LABEL_LENGTH = 63

ALLOWED_SCHEMES = frozenset({"http", "https"})

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ALPHA_TLD_RE = re.compile(r"^[a-z]{2,63}$")
_PUNYCODE_TLD_RE = re.compile(r"^xn--[a-z0-9-]{1,59}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)

SPECIAL_USE_TLDS = frozenset(
    {
        "localhost", "local", "localdomain", "internal", "intranet",
        "lan", "home", "corp", "private", "test", "invalid", "example",
        "onion", "arpa",
    }
)

_UNICODE_DOTS = str.maketrans(
    {"\u3002": ".", "\uff0e": ".", "\uff61": "."}
)

_DNS_RECORD_PREFIXES = {
    "dmarc": "_dmarc",
    "mta-sts": "_mta-sts",
    "tls-rpt": "_smtp._tls",
}


class InvalidDomainError(ValueError):
    """Domain girdisi doğrulama kurallarını karşılamadığında yükseltilir."""


@dataclass(frozen=True)
class DomainTarget:
    """Doğrulanmış domainin toplayıcılar tarafından kullanılan gösterimi."""

    original: str
    hostname: str
    unicode_hostname: str
    tld: str
    registered_domain: str | None
    is_idn: bool



def _extract_hostname(value: str) -> str:
    """URL veya çıplak domain girdisinden hostname'i çıkarır."""

    if "\\" in value:
        raise InvalidDomainError("Girdi ters bölü karakteri içeremez.")

    candidate = (
        value
        if _SCHEME_RE.match(value) or value.startswith("//")
        else f"//{value}"
    )

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise InvalidDomainError("URL biçimi veya port değeri geçersiz.") from exc

    if parsed.scheme and parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise InvalidDomainError("Yalnızca http ve https şemaları kabul edilir.")

    if "@" in parsed.netloc:
        raise InvalidDomainError("Kullanıcı bilgisi içeren URL kabul edilmez.")

    if any(char.isspace() or ord(char) < 32 for char in value):
        raise InvalidDomainError("Girdi boşluk veya kontrol karakteri içeremez.")

    if port is not None and not 1 <= port <= 65535:
        raise InvalidDomainError("Port numarası 1-65535 aralığında olmalıdır.")

    if not hostname:
        raise InvalidDomainError("Geçerli bir domain adı bulunamadı.")

    return hostname



def _reject_ip_address(hostname: str) -> None:
    """Bu modülün yalnızca domain adı kabul etmesini sağlar."""
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return
    raise InvalidDomainError("IP adresi yerine domain adı girilmelidir.")


def _to_ascii(hostname: str) -> str:
    """Unicode domaini ASCII/Punycode biçimine dönüştürür."""
    try:
        if idna is not None:
            return idna.encode(
                hostname, uts46=True, transitional=False
            ).decode("ascii")
        return hostname.encode("idna").decode("ascii")
    except (UnicodeError, ValueError) as exc:
        raise InvalidDomainError("Domain karakterleri geçersiz.") from exc


def _decode_punycode(label: str) -> str:
    """Punycode etiketini Unicode biçimine dönüştürür."""
    try:
        if idna is not None:
            return idna.decode(label)
        return label.encode("ascii").decode("idna")
    except (UnicodeError, ValueError) as exc:
        raise InvalidDomainError("Punycode etiketi geçersiz.") from exc


def _validate_punycode_labels(labels: list[str]) -> None:
    for label in labels:
        if label.startswith("xn--"):
            _decode_punycode(label)


def _to_unicode(hostname: str) -> str:
    """Punycode etiketlerini okunabilir Unicode biçimine dönüştürür."""
    try:
        return ".".join(
            _decode_punycode(label) if label.startswith("xn--") else label
            for label in hostname.split(".")
        )
    except InvalidDomainError:
        return hostname


def normalize_domain(
    value: str,
    *,
    allow_special_use: bool = False,
) -> str:
    """
    Domain veya URL girdisini küçük harfli ASCII hostname'e dönüştürür.

    Yalnızca HTTP/HTTPS URL şemaları kabul edilir. Kullanıcı bilgisi ve ters
    bölü reddedilir; geçerli port kontrol edilir ancak sonuçtan çıkarılır.
    """
    if not isinstance(value, str):
        raise InvalidDomainError("Domain metin biçiminde olmalıdır.")

    value = value.strip()
    if not value:
        raise InvalidDomainError("Domain boş olamaz.")
    if len(value) > MAX_INPUT_LENGTH:
        raise InvalidDomainError("Girdi izin verilen uzunluğu aşıyor.")
    if _CONTROL_CHARS_RE.search(value):
        raise InvalidDomainError("Girdi kontrol karakteri içeremez.")

    # Türkçe büyük İ'nin lower() dönüşümünde oluşan birleşik noktayı önler.
    value = value.replace("\u0130", "i")

    hostname = _extract_hostname(value).lower().translate(_UNICODE_DOTS)

    # FQDN biçimindeki tek sondaki nokta geçerlidir.
    if hostname.endswith("."):
        hostname = hostname[:-1]

    _reject_ip_address(hostname)
    hostname = _to_ascii(hostname)

    if len(hostname) > MAX_DOMAIN_LENGTH:
        raise InvalidDomainError("Domain uzunluğu DNS sınırını aşıyor.")

    labels = hostname.split(".")
    if len(labels) < 2:
        raise InvalidDomainError("Domain en az iki bölüm içermelidir.")

    for label in labels:
        if len(label) > MAX_LABEL_LENGTH or not _LABEL_RE.fullmatch(label):
            raise InvalidDomainError("Domain etiketi geçersiz.")

    tld = labels[-1]
    if not (
        _ALPHA_TLD_RE.fullmatch(tld)
        or _PUNYCODE_TLD_RE.fullmatch(tld)
    ):
        raise InvalidDomainError("Domain uzantısı geçersiz.")

    _validate_punycode_labels(labels)

    if not allow_special_use and tld in SPECIAL_USE_TLDS:
        raise InvalidDomainError(
            "Özel amaçlı domain uzantısına izin verilmiyor."
        )

    return hostname


def validate_domain(
    value: str,
    *,
    allow_special_use: bool = False,
) -> bool:
    """Domain geçerliyse True, değilse False döndürür."""
    try:
        normalize_domain(value, allow_special_use=allow_special_use)
    except InvalidDomainError:
        return False
    return True


@lru_cache(maxsize=1)
def _get_tld_extractor():
    """Public Suffix List extractor'ını ağ erişimi olmadan oluşturur."""
    if tldextract is None:
        return None
    return tldextract.TLDExtract(suffix_list_urls=())


def get_registered_domain(hostname: str) -> str | None:
    """Public Suffix List kullanarak kayıtlı ana domaini (eTLD+1) bulur."""
    extractor = _get_tld_extractor()
    if extractor is None:
        return None

    result = extractor(hostname)
    registered = getattr(result, "top_domain_under_public_suffix", None)
    if not registered:
        registered = getattr(result, "registered_domain", None)

    return registered or None


def parse_target(
    value: str,
    *,
    allow_special_use: bool = False,
) -> DomainTarget:
    """Girdiyi doğrular ve toplayıcılar için DomainTarget nesnesi üretir."""
    hostname = normalize_domain(
        value,
        allow_special_use=allow_special_use,
    )

    return DomainTarget(
        original=value.strip(),
        hostname=hostname,
        unicode_hostname=_to_unicode(hostname),
        tld=hostname.rsplit(".", 1)[-1],
        registered_domain=get_registered_domain(hostname),
        is_idn=any(
            label.startswith("xn--") for label in hostname.split(".")
        ),
    )


def normalize_many(
    values: Iterable[str],
    *,
    allow_special_use: bool = False,
) -> tuple[list[str], list[tuple[str, str]]]:
    """Girdileri topluca işler; geçerli domainleri ve hataları döndürür."""
    valid: dict[str, None] = {}
    errors: list[tuple[str, str]] = []

    for raw in values:
        try:
            hostname = normalize_domain(
                raw,
                allow_special_use=allow_special_use,
            )
            valid[hostname] = None
        except InvalidDomainError as exc:
            errors.append((str(raw), str(exc)))

    return list(valid), errors


def dns_record_name(
    kind: str,
    hostname: str,
    *,
    selector: str | None = None,
) -> str:
    """
    DMARC, MTA-STS, TLS-RPT veya DKIM DNS kayıt adını üretir.

    Alt çizgili önekler kullanıcı girdisinden değil, bu fonksiyonun sabit
    kayıt türlerinden üretilir.
    """
    base = normalize_domain(hostname)
    kind = kind.lower() if isinstance(kind, str) else kind

    if kind == "dkim":
        if not isinstance(selector, str):
            raise InvalidDomainError("DKIM selector metin biçiminde olmalıdır.")

        selector = selector.lower()
        parts = selector.split(".")
        if not selector or not all(_LABEL_RE.fullmatch(part) for part in parts):
            raise InvalidDomainError("DKIM selector geçersiz.")

        name = f"{selector}._domainkey.{base}"

    elif kind in _DNS_RECORD_PREFIXES:
        if selector is not None:
            raise InvalidDomainError(
                "selector yalnızca DKIM kayıt türünde kullanılabilir."
            )
        name = f"{_DNS_RECORD_PREFIXES[kind]}.{base}"

    else:
        raise ValueError(f"Bilinmeyen DNS kayıt türü: {kind!r}")

    if len(name) > MAX_DOMAIN_LENGTH:
        raise InvalidDomainError("DNS kayıt adı çok uzun.")

    return name
