"""Hedef (target) ayrıştırma ve güvenlik kontrolü.

Kullanıcıdan gelen hedefin localhost, özel IP ya da iç ağ adresi olmasını
engelliyoruz; aksi halde backend başka sistemlere istek atmak için
kötüye kullanılabilir (SSRF).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
from dataclasses import dataclass
from typing import Literal, Optional
from urllib.parse import urlsplit

TargetType = Literal["url", "domain", "ip"]

BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain"}
BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa")


class InvalidTarget(ValueError):
    pass


@dataclass(frozen=True)
class Target:
    original: str          # kullanıcının girdiği (envelope.target'a bu yazılır)
    type: TargetType
    host: str              # url ise host kısmı; domain/ip ise kendisi
    url: Optional[str] = None

    @property
    def host_is_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
            return True
        except ValueError:
            return False


def _normalize_host(host: str) -> str:
    host = host.strip().strip("[]").rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidTarget(f"geçersiz alan adı: {host}") from exc


def _check_host_allowed(host: str) -> None:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
            raise InvalidTarget(f"iç ağ adresi analiz edilemez: {host}")
        if "." not in host or len(host) > 253:
            raise InvalidTarget(f"geçersiz alan adı: {host}")
        return
    if not ip.is_global:
        raise InvalidTarget(f"özel/rezerve IP analiz edilemez: {host}")


def parse_target(value: str) -> Target:
    raw = (value or "").strip()
    if not raw:
        raise InvalidTarget("hedef boş")

    if "://" in raw:
        try:
            parts = urlsplit(raw)
        except ValueError as exc:
            raise InvalidTarget(f"geçersiz URL: {raw}") from exc
        if parts.scheme.lower() not in ("http", "https"):
            raise InvalidTarget(f"desteklenmeyen şema: {parts.scheme}")
        if not parts.hostname:
            raise InvalidTarget(f"URL'de host yok: {raw}")
        host = _normalize_host(parts.hostname)
        _check_host_allowed(host)
        return Target(original=raw, type="url", host=host, url=raw)

    host = _normalize_host(raw)
    _check_host_allowed(host)
    try:
        ipaddress.ip_address(host)
        return Target(original=raw, type="ip", host=host)
    except ValueError:
        return Target(original=raw, type="domain", host=host)



def url_key(value: str) -> tuple[str, str, int, str, str] | None:
    """Compare host case-insensitively without stripping path/query slashes."""
    try:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username is not None:
            return None
        port = parts.port
        if port is None:
            port = 443 if parts.scheme == "https" else 80
        return parts.scheme, _normalize_host(parts.hostname), port, parts.path or "/", parts.query
    except (ValueError, UnicodeError):
        return None


def history_code(target: Target, secret: str) -> str | None:
    """Keyed code of an exact URL. Domains and IPs are identified by type and host."""
    key = url_key(target.url) if target.url else None
    if not secret or key is None:
        return None
    message = json.dumps(["reputation-url-v1", *key]).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def same_url(left: str, right: str) -> bool:
    # Older stored targets may contain userinfo. Never strip it into a match.
    if left == right and left.lower().startswith(("http://", "https://")):
        return True
    key = url_key(left)
    return key is not None and key == url_key(right)
