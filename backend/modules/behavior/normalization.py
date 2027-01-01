"""Temiz Behavior verisini karşılaştırılabilir, tipli biçime dönüştürür."""

from __future__ import annotations

import ipaddress
import re
from email.message import Message
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field

from .cleaner import clean_behavior_raw_data

_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class BehaviorNormalizationError(ValueError):
    """Behavior verisi kayıpsız ve güvenli biçimde normalize edilemedi."""


BLOCKED_DESTINATION = "[blocked]"


class NormalizedRedirectEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    source_url: str = Field(alias="from")
    status_code: int = Field(ge=100, le=599)
    destination_url: str = Field(alias="to")


class NormalizedContentType(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    media_type: str
    parameters: dict[str, str]
    canonical: str


class NormalizedSecurityHeaders(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    hsts_header: str | None = None
    hsts_max_age: str | None = None
    csp_header: str | None = None


class BehaviorNormalizedData(BaseModel):
    """Analysis feature extraction için normalize edilmiş Behavior verisi."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status_code: int | None = Field(default=None, ge=100, le=599)
    response_time_seconds: float | None = Field(
        default=None,
        ge=0,
        allow_inf_nan=False,
    )

    https_enabled: bool | None = None
    redirect_count: int = Field(ge=0)
    redirect_chain: list[NormalizedRedirectEntry]
    content_type: NormalizedContentType | None = None
    page_title: str | None = None
    security_headers: NormalizedSecurityHeaders


def normalize_http_url(value: str, *, field_name: str = "URL") -> str:
    """HTTP(S) URL bileşenlerini standartlaştırır; ağ/DNS erişimi yapmaz."""

    if not isinstance(value, str) or not value:
        raise BehaviorNormalizationError(f"{field_name}: URL boş olamaz.")
    if any(character.isspace() or ord(character) < 32 for character in value):
        raise BehaviorNormalizationError(f"{field_name}: URL boşluk veya kontrol karakteri içeremez.")
    if "\\" in value:
        raise BehaviorNormalizationError(f"{field_name}: URL ters eğik çizgi içeremez.")

    try:
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"}:
            raise BehaviorNormalizationError(f"{field_name}: yalnızca HTTP(S) URL desteklenir.")
        if not parts.netloc:
            raise BehaviorNormalizationError(f"{field_name}: URL mutlak olmalı ve host içermeli.")
        if parts.username is not None or parts.password is not None:
            raise BehaviorNormalizationError(f"{field_name}: URL kullanıcı bilgisi içeremez.")
        if parts.netloc.endswith(":"):
            raise BehaviorNormalizationError(f"{field_name}: port değeri boş olamaz.")

        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise BehaviorNormalizationError(f"{field_name}: geçersiz URL veya port.") from exc

    if not host:
        raise BehaviorNormalizationError(f"{field_name}: URL host içermeli.")
    if "%" in host:
        raise BehaviorNormalizationError(f"{field_name}: zone-id içeren host desteklenmiyor.")

    bracketed_host = parts.netloc.startswith("[")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if bracketed_host:
            raise BehaviorNormalizationError(f"{field_name}: köşeli parantez içindeki host geçerli IPv6 değil.")
        try:
            ascii_host = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise BehaviorNormalizationError(f"{field_name}: host IDNA biçimine dönüştürülemedi.") from exc

        if (
            not ascii_host
            or len(ascii_host) > 253
            or any(not _DNS_LABEL.fullmatch(label) for label in ascii_host.split("."))
        ):
            raise BehaviorNormalizationError(f"{field_name}: geçersiz host.")
        normalized_host = ascii_host
    else:
        normalized_host = address.compressed
        if address.version == 6:
            normalized_host = f"[{normalized_host}]"

    if port is not None and not 1 <= port <= 65535:
        raise BehaviorNormalizationError(f"{field_name}: port 1 ile 65535 arasında olmalı.")
    if port == (443 if scheme == "https" else 80):
        port = None

    netloc = normalized_host if port is None else f"{normalized_host}:{port}"
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, parts.fragment))


def _normalize_content_type(value: str | None) -> NormalizedContentType | None:
    if value is None:
        return None

    raw_media_type = value.split(";", 1)[0].strip()
    if raw_media_type.count("/") != 1:
        raise BehaviorNormalizationError("Content-Type media type biçimi geçersiz.")
    major, minor = (part.strip().lower() for part in raw_media_type.split("/", 1))
    if not _TOKEN.fullmatch(major) or not _TOKEN.fullmatch(minor):
        raise BehaviorNormalizationError("Content-Type media type biçimi geçersiz.")
    media_type = f"{major}/{minor}"

    message = Message()
    message["content-type"] = value
    parsed = message.get_params(header="content-type", unquote=True)
    if not parsed or parsed[0][0].lower() != media_type:
        raise BehaviorNormalizationError("Content-Type parametreleri çözümlenemedi.")

    parameters: dict[str, str] = {}
    for name, parameter_value in parsed[1:]:
        if not name or parameter_value is None:
            raise BehaviorNormalizationError("Content-Type parametresi eksik veya geçersiz.")
        normalized_name = name.strip().lower()
        if not _TOKEN.fullmatch(normalized_name):
            raise BehaviorNormalizationError("Content-Type parametre adı geçersiz.")
        if normalized_name in parameters:
            raise BehaviorNormalizationError("Content-Type parametresi birden fazla kez tanımlandı.")
        normalized_value = str(parameter_value).strip()
        if normalized_name == "charset":
            normalized_value = normalized_value.lower()
        parameters[normalized_name] = normalized_value

    canonical = media_type
    for name, parameter_value in sorted(parameters.items()):
        if _TOKEN.fullmatch(parameter_value):
            serialized_value = parameter_value
        else:
            escaped_value = parameter_value.replace("\\", "\\\\").replace('"', '\\"')
            serialized_value = f'"{escaped_value}"'
        canonical += f"; {name}={serialized_value}"

    return NormalizedContentType(
        media_type=media_type,
        parameters=parameters,
        canonical=canonical,
    )


def _normalize_hsts(value: str | None) -> tuple[str | None, str | None]:
    if value is None:
        return None, None

    normalized_directives: list[str] = []
    max_ages: list[str | None] = []
    # RFC 6797 §6.1: semicolons inside quoted extensions are not separators.
    directives = []
    start = 0
    quoted = escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == ";" and not quoted:
            directives.append(value[start:index])
            start = index + 1
    if quoted:
        return value, None
    directives.append(value[start:])
    for raw_directive in directives:
        directive = raw_directive.strip()
        if not directive:
            continue

        name, separator, raw_value = directive.partition("=")
        normalized_name = name.strip().lower()
        if normalized_name == "max-age":
            age = raw_value.strip() if separator else ""
            if len(age) >= 2 and age.startswith('"') and age.endswith('"'):
                age = re.sub(r"\\(.)", r"\1", age[1:-1])
            if age.isascii() and age.isdecimal():
                canonical_age = age.lstrip("0") or "0"
                max_ages.append(canonical_age)
                normalized_directives.append(f"max-age={canonical_age}")
            else:
                max_ages.append(None)
                normalized_directives.append("max-age=" + age)
        elif separator:
            normalized_directives.append(f"{normalized_name}={raw_value.strip()}")
        else:
            normalized_directives.append(normalized_name)

    max_age = max_ages[0] if len(max_ages) == 1 else None
    return "; ".join(normalized_directives) or None, max_age


def _normalize_csp(value: str | None) -> str | None:
    if value is None:
        return None
    return " ".join(value.split()) or None


def normalize_behavior_data(
    cleaned_data: dict[str, Any], *, issues: list[str] | None = None
) -> BehaviorNormalizedData:
    """Normalize strictly unless a caller collects recoverable HTTP field errors.

    Structural errors always fail. A caller supplying issues must mark degraded
    observations partial before scoring.
    """

    cleaned = clean_behavior_raw_data(cleaned_data)
    redirect_chain = cleaned["redirect_chain"]
    redirect_count = cleaned["redirect_count"]
    if redirect_count != len(redirect_chain):
        raise BehaviorNormalizationError(
            "redirect_count ile redirect_chain uzunluğu eşleşmiyor."
        )

    normalized_redirects = []
    for index, redirect in enumerate(redirect_chain):
        source_url = normalize_http_url(
            redirect["from"], field_name=f"redirect_chain[{index}].from"
        )
        try:
            destination_url = normalize_http_url(
                redirect["to"], field_name=f"redirect_chain[{index}].to"
            )
        except BehaviorNormalizationError:
            # Only the observed Location is untrusted. Never repair a broken source or chain.
            if issues is None:
                raise
            issues.append("redirect_target_invalid")
            destination_url = BLOCKED_DESTINATION
        normalized_redirects.append(
            NormalizedRedirectEntry(
                **{
                    "from": source_url,
                    "status_code": redirect["status_code"],
                    "to": destination_url,
                }
            )
        )

    hsts_header, hsts_max_age = _normalize_hsts(
        cleaned["security_headers"]["hsts"]
    )
    try:
        content_type = _normalize_content_type(cleaned["content_type"])
    except BehaviorNormalizationError:
        if issues is None:
            raise
        issues.append("content_type_invalid")
        content_type = None

    return BehaviorNormalizedData(
        status_code=cleaned["status_code"],
        response_time_seconds=cleaned["response_time_seconds"],
        https_enabled=cleaned["https_enabled"],
        redirect_count=redirect_count,
        redirect_chain=normalized_redirects,
        content_type=content_type,
        page_title=cleaned["page_title"],
        security_headers=NormalizedSecurityHeaders(
            hsts_header=hsts_header,
            hsts_max_age=hsts_max_age,
            csp_header=_normalize_csp(cleaned["security_headers"]["csp"]),
        ),
    )


__all__ = [
    "BehaviorNormalizationError",
    "BehaviorNormalizedData",
    "NormalizedContentType",
    "NormalizedRedirectEntry",
    "NormalizedSecurityHeaders",
    "normalize_behavior_data",
    "normalize_http_url",
]
