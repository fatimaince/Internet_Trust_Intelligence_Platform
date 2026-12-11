"""Infrastructure modülü ortak veri modelleri (yalnızca standart kütüphane)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class ResolvedIP:
    ip: str
    version: int          # 4 | 6
    record_type: str      # 'A' | 'AAAA'
    ttl: int | None


@dataclass(frozen=True)
class CollectionIssue:
    """Toplama sırasında oluşan hata/uyarı (collection_errors tablosuna yazılır)."""
    stage: str
    entity: str | None
    error_type: str
    message: str


@dataclass
class AsnInfo:
    ip: str
    lookup_status: str            # 'ok' | 'not_found' | 'error'
    collected_at: datetime
    query_name: str | None = None
    asn: int | None = None        # birincil origin ASN; çoklu origin varsa ilki
    origin_asns: list[int] = field(default_factory=list)
    bgp_prefix: str | None = None
    country_code: str | None = None   # REGISTRY kaydı, fiziksel konum DEĞİL
    registry: str | None = None
    allocated_on: str | None = None
    as_name: str | None = None
    org_name: str | None = None
    error_message: str | None = None
    warnings: list[str] = field(default_factory=list)


@dataclass
class CollectionResult:
    domain: str
    collected_at: datetime
    dns_status: str               # 'resolved' | 'nxdomain' | 'no_addresses' | 'error'
    ips: list[ResolvedIP] = field(default_factory=list)
    asns: list[AsnInfo] = field(default_factory=list)
    issues: list[CollectionIssue] = field(default_factory=list)
