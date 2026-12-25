
"""Behavior hedef URL ayrıştırma ve güvenlik kontrolleri."""

from __future__ import annotations

import ipaddress
import re
import socket

from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit
from typing import Optional


BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain"
}

BLOCKED_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".home.arpa"
)


class InvalidTarget(ValueError):
    """Geçersiz veya izin verilmeyen web hedefi."""


@dataclass(frozen=True)
class Target:
    original: str
    url: str
    host: str
    resolved_addresses: tuple[str, ...] = ()


def normalize_host(host: str) -> str:
    """Domain veya IP adresini standartlaştırır."""

    host = host.strip().strip("[]").rstrip(".").lower()

    if not host:
        raise InvalidTarget("Domain veya IP adresi boş.")

    if "%" in host:
        raise InvalidTarget("IP zone identifier kullanılamaz.")

    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass

    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidTarget("Geçersiz domain adı.") from exc

    if len(host) > 253 or "." not in host:
        raise InvalidTarget("Geçersiz domain adı.")

    labels = host.split(".")

    for label in labels:
        if (
            not label
            or len(label) > 63
            or not re.fullmatch(r"[a-z0-9-]+", label)
            or label.startswith("-")
            or label.endswith("-")
        ):
            raise InvalidTarget("Geçersiz domain biçimi.")

    return host


def resolve_allowed_addresses(host: str, port: int) -> tuple[str, ...]:
    """Host'u bir kez çözümler, tüm adresleri doğrular ve doğrulananları döndürür."""

    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
        raise InvalidTarget(f"İç ağ adresi analiz edilemez: {host}")

    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            records = socket.getaddrinfo(
                host,
                port,
                type=socket.SOCK_STREAM
            )

            addresses = {
                ipaddress.ip_address(record[4][0].split("%")[0])
                for record in records
            }

        except socket.gaierror as exc:
            raise InvalidTarget(
                f"Domain DNS üzerinden çözümlenemedi: {host}"
            ) from exc

    if not addresses:
        raise InvalidTarget("Hedef için IP adresi bulunamadı.")

    for address in addresses:
        if not address.is_global:
            raise InvalidTarget(
                f"Özel veya genel erişime açık olmayan IP engellendi: {address}"
            )

    return tuple(sorted(str(address) for address in addresses))


def check_host_allowed(host: str, port: int) -> None:
    """Özel ve genel erişime açık olmayan hedefleri reddeder."""

    resolve_allowed_addresses(host, port)


def parse_target(value: str) -> Target:
    """Kullanıcı URL'sini doğrular ve normalize eder."""

    raw = (value or "").strip()

    if not raw:
        raise InvalidTarget("URL boş olamaz.")

    if "://" not in raw:
        raw = "https://" + raw

    try:
        parts = urlsplit(raw)
        host_value = parts.hostname
        port = parts.port

    except ValueError as exc:
        raise InvalidTarget(f"Geçersiz URL: {raw}") from exc

    scheme = parts.scheme.lower()

    if scheme not in ("http", "https"):
        raise InvalidTarget("Yalnızca HTTP ve HTTPS desteklenir.")

    if not host_value:
        raise InvalidTarget("URL içerisinde domain bulunamadı.")

    if "@" in parts.netloc:raise InvalidTarget(
        "URL içerisinde kullanıcı bilgisi kullanılamaz."
    )

    host = normalize_host(host_value)

    expected_port = 443 if scheme == "https" else 80

    if port is not None and port != expected_port:
        raise InvalidTarget("Yalnızca standart web portlarına izin verilir.")

    resolved_addresses = resolve_allowed_addresses(host, expected_port)

    host_for_url = f"[{host}]" if ":" in host else host

    netloc = (
        f"{host_for_url}:{port}"
        if port is not None
        else host_for_url
    )

    normalized_url = urlunsplit((
        scheme,
        netloc,
        parts.path or "/",
        parts.query,
        ""
    ))

    return Target(
        original=value.strip(),
        url=normalized_url,
        host=host,
        resolved_addresses=resolved_addresses,
    )
