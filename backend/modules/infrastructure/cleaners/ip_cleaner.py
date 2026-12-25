"""IP doğrulama, normalizasyon, yinelenenleri temizleme ve adres kategorisi.

Kategori YALNIZCA tanımlayıcı bilgidir; tek başına risk kanıtı değildir.
"""
from __future__ import annotations

import ipaddress
from typing import Iterable

from modules.infrastructure.models import CleanIP, CollectionIssue, ResolvedIP

_N = ipaddress.ip_network
_CGNAT = _N("100.64.0.0/10")
_DOC = [_N("192.0.2.0/24"), _N("198.51.100.0/24"), _N("203.0.113.0/24"), _N("2001:db8::/32")]
_BENCH = _N("198.18.0.0/15")
_PRIVATE = [_N("10.0.0.0/8"), _N("172.16.0.0/12"), _N("192.168.0.0/16"), _N("fc00::/7")]
_TRANSITION = {_N("2002::/16"): "transition_6to4", _N("2001::/32"): "transition_teredo",
               _N("64:ff9b::/96"): "transition_nat64"}


def parse_ip(raw):
    """-> (ip_obj, flags). Geçersizse ValueError. IPv6 zone id ('%eth0') atılır."""
    if not isinstance(raw, str):
        raise ValueError("IP metin olmalıdır")
    s, flags = raw.strip(), []
    if "%" in s:
        s = s.split("%", 1)[0]
        flags.append("zone_id_stripped")
    return ipaddress.ip_address(s), flags


def classify_ip(ip) -> tuple[str, list[str]]:
    flags: list[str] = []
    if ip.version == 6 and ip.ipv4_mapped is not None:
        flags.append("ipv4_mapped")
        ip = ip.ipv4_mapped
    for net, flag in _TRANSITION.items():
        if ip.version == net.version and ip in net:
            return "transition", flags + [flag]
    if ip.is_unspecified:
        return "unspecified", flags
    if ip.is_loopback:
        return "loopback", flags
    if ip.is_link_local:
        return "link_local", flags
    if ip.is_multicast:
        return "multicast", flags
    if ip.version == 4 and ip in _CGNAT:
        return "carrier_grade_nat", flags
    if any(ip.version == n.version and ip in n for n in _DOC):
        return "documentation", flags
    if ip.version == 4 and ip in _BENCH:
        return "benchmarking", flags
    if any(ip.version == n.version and ip in n for n in _PRIVATE):
        return "private", flags
    return ("global" if ip.is_global else "reserved"), flags


def clean_ips(raw_ips: Iterable[ResolvedIP]) -> tuple[list[CleanIP], list[CollectionIssue], dict]:
    issues: list[CollectionIssue] = []
    by_ip: dict[str, CleanIP] = {}
    stats = {"received": 0, "invalid": 0, "duplicates": 0}

    for r in raw_ips:
        stats["received"] += 1
        raw = getattr(r, "ip", None)
        try:
            ip, parse_flags = parse_ip(raw)
        except ValueError as exc:
            stats["invalid"] += 1
            issues.append(CollectionIssue("cleaning", str(raw)[:100], "invalid_ip", f"Geçersiz IP atıldı: {exc}"))
            continue
        declared_rtype = getattr(r, "record_type", None)
        expected = "A" if ip.version == 4 else "AAAA"
        if ip.version == 6 and ip.ipv4_mapped is not None:
            pass  # AAAA içinde IPv4-mapped adres: bayraklanır, atılmaz
        if declared_rtype != expected:
            stats["invalid"] += 1
            issues.append(CollectionIssue("cleaning", str(ip), "address_family_mismatch",
                                          f"{declared_rtype} kaydında IPv{ip.version} adresi atıldı."))
            continue
        ttl = r.ttl if isinstance(r.ttl, int) and not isinstance(r.ttl, bool) and r.ttl >= 0 else None
        key = str(ip)
        if key in by_ip:
            stats["duplicates"] += 1
            existing = by_ip[key]
            if ttl is not None:
                existing.ttl = ttl if existing.ttl is None else min(existing.ttl, ttl)
            continue
        category, cflags = classify_ip(ip)
        by_ip[key] = CleanIP(key, ip.version, expected, ttl, category, parse_flags + cflags)

    ordered = sorted(by_ip.values(), key=lambda c: (c.version, ipaddress.ip_address(c.ip).packed))
    return ordered, issues, stats
