"""Domain girdisi doğrulama ve normalizasyon (Infrastructure veri toplama bağımlılığı)."""
import ipaddress
import re

from .errors import InvalidDomainError

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(raw: str) -> str:
    if not isinstance(raw, str):
        raise InvalidDomainError("Domain metin olmalıdır.")
    d = raw.strip().lower()
    if not d:
        raise InvalidDomainError("Domain boş olamaz.")
    if any(ch.isspace() for ch in d) or any(ch in d for ch in "/:@?#\\"):
        raise InvalidDomainError("Yalnızca alan adı girin (URL, port, yol veya boşluk olmadan).")
    if d.endswith("."):
        d = d[:-1]
    if not d.isascii():
        try:
            d = d.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise InvalidDomainError("Geçersiz uluslararası alan adı (IDN).") from exc
    try:
        ipaddress.ip_address(d)
    except ValueError:
        pass
    else:
        raise InvalidDomainError("IP adresi değil, alan adı girin.")
    if len(d) > 253:
        raise InvalidDomainError("Domain 253 karakterden uzun olamaz.")
    labels = d.split(".")
    if len(labels) < 2:
        raise InvalidDomainError("Domain en az iki etiketten oluşmalıdır (ör. example.com).")
    for label in labels:
        if not _LABEL.match(label):
            raise InvalidDomainError(f"Geçersiz etiket: '{label}'.")
    if labels[-1].isdigit():
        raise InvalidDomainError("Üst düzey etiket yalnızca rakamlardan oluşamaz.")
    return d
