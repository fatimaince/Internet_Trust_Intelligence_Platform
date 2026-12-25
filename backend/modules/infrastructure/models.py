"""Infrastructure modÃ¼lÃ¼ ortak veri modelleri (yalnÄ±zca standart kÃ¼tÃ¼phane)."""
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
    """Toplama sÄ±rasÄ±nda oluÅŸan hata/uyarÄ± (collection_errors tablosuna yazÄ±lÄ±r)."""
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
    asn: int | None = None        # birincil origin ASN; Ã§oklu origin varsa ilki
    origin_asns: list[int] = field(default_factory=list)
    bgp_prefix: str | None = None
    country_code: str | None = None   # REGISTRY kaydÄ±, fiziksel konum DEÄÄ°L
    registry: str | None = None
    allocated_on: str | None = None
    as_name: str | None = None
    org_name: str | None = None
    error_message: str | None = None
    warnings: list[str] = field(default_factory=list)
    raw_origin: list[str] = field(default_factory=list)   # kanÄ±t iÃ§in ham Cymru origin TXT satÄ±rlarÄ±
    raw_asn: str | None = None                            # kanÄ±t iÃ§in ham AS aÃ§Ä±klama TXT satÄ±rÄ±


@dataclass
class CollectionResult:
    domain: str
    collected_at: datetime
    dns_status: str               # 'resolved' | 'nxdomain' | 'no_addresses' | 'error'
    ips: list[ResolvedIP] = field(default_factory=list)
    asns: list[AsnInfo] = field(default_factory=list)
    issues: list[CollectionIssue] = field(default_factory=list)


# ---------------- AÅŸama 4: temizlenmiÅŸ veri modelleri ----------------
@dataclass
class CleanIP:
    ip: str                       # kanonik (sÄ±kÄ±ÅŸtÄ±rÄ±lmÄ±ÅŸ) biÃ§im
    version: int
    record_type: str
    ttl: int | None
    category: str                 # global | private | loopback | link_local | multicast | carrier_grade_nat |
                                  # documentation | benchmarking | unspecified | reserved | transition
    flags: list[str] = field(default_factory=list)


@dataclass
class CleanAsn:
    ip: str
    lookup_status: str
    collected_at: datetime
    asn: int | None = None
    origin_asns: list[int] = field(default_factory=list)
    asn_class: str | None = None  # public | private | documentation | reserved | as_trans
    bgp_prefix: str | None = None
    country_code: str | None = None   # registry Ã¼lkesi, fiziksel konum DEÄÄ°L
    registry: str | None = None
    allocated_on: str | None = None
    as_name: str | None = None
    org_name: str | None = None
    error_message: str | None = None
    missing_fields: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    query_name: str | None = None
    raw_origin: list[str] = field(default_factory=list)
    raw_asn: str | None = None


@dataclass
class DataQuality:
    """Ham veri kalitesi sayaÃ§larÄ±. Bu bir Confidence Score DEÄÄ°LDÄ°R; Confidence ayrÄ±ca (AÅŸama 8) hesaplanÄ±r."""
    ips_received: int = 0
    ips_valid: int = 0
    ips_invalid: int = 0
    duplicates_removed: int = 0
    ips_non_global: int = 0
    asn_records_received: int = 0
    asn_ok: int = 0
    asn_not_found: int = 0
    asn_error: int = 0
    asn_missing_record: int = 0
    asn_orphans_dropped: int = 0
    asn_with_missing_fields: int = 0
    unique_asns: int = 0
    unique_prefixes: int = 0
    cleaning_issues: int = 0


@dataclass
class CleanedCollection:
    domain: str
    collected_at: datetime
    dns_status: str
    ips: list[CleanIP] = field(default_factory=list)
    asns: list[CleanAsn] = field(default_factory=list)
    issues: list[CollectionIssue] = field(default_factory=list)   # toplama + temizleme sorunlarÄ±
    quality: DataQuality = field(default_factory=DataQuality)
