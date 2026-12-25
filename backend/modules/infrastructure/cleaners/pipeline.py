"""Temizleme boru hattı: CollectionResult -> CleanedCollection."""
from __future__ import annotations

from datetime import date

from modules.infrastructure.models import CleanedCollection, CollectionResult, DataQuality

from .asn_cleaner import clean_asns
from .ip_cleaner import clean_ips


def clean_collection(result: CollectionResult, *, today: date | None = None) -> CleanedCollection:
    ips, ip_issues, ip_stats = clean_ips(result.ips)
    asns, asn_issues, asn_stats = clean_asns(result.asns, ips, today=today)
    new_issues = ip_issues + asn_issues

    q = DataQuality(
        ips_received=ip_stats["received"], ips_valid=len(ips), ips_invalid=ip_stats["invalid"],
        duplicates_removed=ip_stats["duplicates"], ips_non_global=sum(1 for i in ips if i.category != "global"),
        asn_records_received=asn_stats["received"],
        asn_ok=sum(a.lookup_status == "ok" for a in asns),
        asn_not_found=sum(a.lookup_status == "not_found" for a in asns),
        asn_error=sum(a.lookup_status == "error" for a in asns),
        asn_missing_record=asn_stats["missing_record"], asn_orphans_dropped=asn_stats["orphans"],
        asn_with_missing_fields=sum(1 for a in asns if a.missing_fields),
        unique_asns=len({n for a in asns for n in a.origin_asns}),
        unique_prefixes=len({a.bgp_prefix for a in asns if a.bgp_prefix}),
        cleaning_issues=len(new_issues),
    )
    return CleanedCollection(domain=result.domain, collected_at=result.collected_at,
                             dns_status=result.dns_status, ips=ips, asns=asns,
                             issues=list(result.issues) + new_issues, quality=q)
