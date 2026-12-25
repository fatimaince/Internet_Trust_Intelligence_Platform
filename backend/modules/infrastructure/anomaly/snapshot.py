"""Bir analizin karşılaştırılabilir özeti (snapshot). Mevcut analizden veya veritabanındaki geçmiş analizden üretilir."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime

from modules.infrastructure.models import CleanedCollection


@dataclass
class Snapshot:
    analysis_id: str | None
    observed_at: datetime
    ips: frozenset = frozenset()
    categories: dict = field(default_factory=dict)       # ip -> adres kategorisi
    ip_asn: dict = field(default_factory=dict)           # ip -> birincil ASN (yalnızca başarılı sorgular)
    asns: frozenset = frozenset()                        # tüm origin ASN'ler
    prefixes: frozenset = frozenset()
    registries: frozenset = frozenset()
    ttl_min: int | None = None
    ttl_max: int | None = None

    @property
    def has_ipv4(self) -> bool:
        return any(":" not in i for i in self.ips)

    @property
    def has_ipv6(self) -> bool:
        return any(":" in i for i in self.ips)


def jaccard(a, b) -> float:
    a, b = set(a), set(b)
    union = a | b
    return 1.0 if not union else len(a & b) / len(union)


def _norm_ip(raw) -> str | None:
    try:
        return str(ipaddress.ip_address(str(raw).strip().split("/")[0].split("%")[0]))
    except ValueError:
        return None


def snapshot_from_cleaned(c: CleanedCollection, analysis_id: str | None = None) -> Snapshot:
    ok = [a for a in c.asns if a.lookup_status == "ok"]
    ttls = [i.ttl for i in c.ips if i.ttl is not None]
    return Snapshot(
        analysis_id=analysis_id, observed_at=c.collected_at,
        ips=frozenset(i.ip for i in c.ips), categories={i.ip: i.category for i in c.ips},
        ip_asn={a.ip: a.asn for a in ok if a.asn is not None},
        asns=frozenset(n for a in ok for n in a.origin_asns),
        prefixes=frozenset(a.bgp_prefix for a in ok if a.bgp_prefix),
        registries=frozenset(a.registry for a in ok if a.registry),
        ttl_min=min(ttls) if ttls else None, ttl_max=max(ttls) if ttls else None)


def snapshot_from_rows(analysis_id: str, observed_at: datetime, ip_rows: list[dict], asn_rows: list[dict]) -> Snapshot:
    """Veritabanı satırlarından (ip_addresses, asn_records) snapshot üretir."""
    id_to_ip, categories, ttls = {}, {}, []
    for r in ip_rows:
        ip = _norm_ip(r.get("ip_address"))
        if ip is None:
            continue
        id_to_ip[r.get("id")] = ip
        categories[ip] = r.get("address_category")
        if isinstance(r.get("ttl"), int):
            ttls.append(r["ttl"])
    ip_asn, asns, prefixes, registries = {}, set(), set(), set()
    for r in asn_rows:
        if r.get("lookup_status") != "ok":
            continue
        ip = id_to_ip.get(r.get("ip_address_id"))
        if ip is None:
            continue
        if r.get("asn") is not None:
            ip_asn[ip] = r["asn"]
        asns.update(r.get("origin_asns") or ([r["asn"]] if r.get("asn") is not None else []))
        if r.get("bgp_prefix"):
            prefixes.add(r["bgp_prefix"])
        if r.get("registry"):
            registries.add(r["registry"])
    return Snapshot(analysis_id, observed_at, frozenset(id_to_ip.values()), categories, ip_asn, frozenset(asns),
                    frozenset(prefixes), frozenset(registries), min(ttls) if ttls else None, max(ttls) if ttls else None)
