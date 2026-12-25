"""CleanedCollection -> InfrastructureFeatures. Saf ve deterministik: ağ/veritabanı erişimi yoktur."""
from __future__ import annotations

import ipaddress
from collections import Counter
from datetime import date

from modules.infrastructure.models import CleanedCollection

from .schema import (
    AsnFeatures, ConsistencyFeatures, FEATURE_SCHEMA_VERSION, InfrastructureFeatures, IpFeatures, NetworkFeatures,
)


def _ratio(num: int, den: int):
    return round(num / den, 4) if den else None


def _ip_features(c: CleanedCollection) -> IpFeatures:
    ips = c.ips
    f = IpFeatures()
    f.count_total = len(ips)
    f.count_v4 = sum(i.version == 4 for i in ips)
    f.count_v6 = sum(i.version == 6 for i in ips)
    f.has_ipv4, f.has_ipv6 = f.count_v4 > 0, f.count_v6 > 0
    f.is_dual_stack = f.has_ipv4 and f.has_ipv6
    f.count_global = sum(i.category == "global" for i in ips)
    f.count_non_global = f.count_total - f.count_global
    f.non_global_ratio = _ratio(f.count_non_global, f.count_total)
    f.category_counts = dict(sorted(Counter(i.category for i in ips).items()))
    ttls = [i.ttl for i in ips if i.ttl is not None]
    f.ttl_known_count = len(ttls)
    if ttls:
        f.ttl_min, f.ttl_max = min(ttls), max(ttls)
        f.ttl_mean = round(sum(ttls) / len(ttls), 2)
        f.ttl_distinct_count = len(set(ttls))
    f.unique_slash24_count = len({ipaddress.ip_network(f"{i.ip}/24", strict=False) for i in ips if i.version == 4})
    f.unique_slash64_count = len({ipaddress.ip_network(f"{i.ip}/64", strict=False) for i in ips if i.version == 6})
    f.ipv4_mapped_count = sum("ipv4_mapped" in i.flags for i in ips)
    f.transition_address_count = sum(any(fl.startswith("transition_") for fl in i.flags) for i in ips)
    return f


def _asn_features(c: CleanedCollection, observed: date) -> AsnFeatures:
    f = AsnFeatures()
    asns = c.asns
    ok = [a for a in asns if a.lookup_status == "ok"]
    f.lookup_ok_count = len(ok)
    f.lookup_not_found_count = sum(a.lookup_status == "not_found" for a in asns)
    f.lookup_error_count = sum(a.lookup_status == "error" for a in asns)

    global_ips = {i.ip for i in c.ips if i.category == "global"}
    f.lookup_global_ok_ratio = _ratio(sum(a.ip in global_ips for a in ok), len(global_ips))

    asn_counter = Counter(a.asn for a in ok if a.asn is not None)
    f.unique_asn_count = len({n for a in ok for n in a.origin_asns})
    f.unique_prefix_count = len({a.bgp_prefix for a in ok if a.bgp_prefix})
    if asn_counter:
        f.primary_asn = sorted(asn_counter.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
    f.asn_ip_counts = {str(k): v for k, v in sorted(asn_counter.items())}
    f.multi_origin_ip_count = sum(len(a.origin_asns) > 1 for a in ok)
    f.asn_class_counts = dict(sorted(Counter(a.asn_class for a in ok if a.asn_class).items()))
    f.has_non_public_asn = any(k != "public" for k in f.asn_class_counts)
    f.registries = sorted({a.registry for a in ok if a.registry})
    f.registry_distinct_count = len(f.registries)
    f.registry_country_codes = sorted({a.country_code for a in ok if a.country_code})
    f.registry_country_distinct_count = len(f.registry_country_codes)
    f.as_names = sorted({a.as_name for a in ok if a.as_name})

    ages = []
    for a in ok:
        if a.allocated_on:
            days = (observed - date.fromisoformat(a.allocated_on)).days
            if days >= 0:
                ages.append(days)
    if ages:
        f.prefix_allocation_age_days_min, f.prefix_allocation_age_days_max = min(ages), max(ages)

    for ver in (4, 6):
        lens = [ipaddress.ip_network(a.bgp_prefix).prefixlen for a in ok
                if a.bgp_prefix and ipaddress.ip_network(a.bgp_prefix).version == ver]
        if lens:
            setattr(f, f"prefix_v{ver}_len_min", min(lens))
            setattr(f, f"prefix_v{ver}_len_max", max(lens))
    return f


def _network_features(a: AsnFeatures, c: CleanedCollection) -> NetworkFeatures:
    f = NetworkFeatures()
    if a.lookup_ok_count == 0:
        return f
    f.single_asn = a.unique_asn_count == 1
    f.spans_multiple_asns = a.unique_asn_count > 1
    f.single_prefix = a.unique_prefix_count == 1 if a.unique_prefix_count else None
    f.spans_multiple_registries = a.registry_distinct_count > 1 if a.registry_distinct_count else None
    prefixes = Counter(x.bgp_prefix for x in c.asns if x.lookup_status == "ok" and x.bgp_prefix)
    f.ips_per_prefix_max = max(prefixes.values()) if prefixes else None
    f.asn_diversity_ratio = _ratio(a.unique_asn_count, a.lookup_ok_count)
    return f


def _consistency_features(c: CleanedCollection) -> ConsistencyFeatures:
    f = ConsistencyFeatures()
    q = c.quality
    f.dns_resolved = c.dns_status == "resolved"
    missing = [a for a in c.asns if a.missing_fields]
    f.asn_records_missing_fields_count = len(missing)
    f.missing_field_ratio = _ratio(len(missing), len(c.asns))
    f.missing_field_counts = dict(sorted(Counter(m for a in c.asns for m in a.missing_fields).items()))
    f.asn_missing_record_count = q.asn_missing_record
    f.all_ips_have_asn_record = (q.asn_missing_record == 0) if c.ips else None
    f.ip_outside_prefix_count = sum("ip_outside_prefix" in a.flags for a in c.asns)
    f.unknown_registry_count = sum("unknown_registry" in a.flags for a in c.asns)
    f.allocation_in_future_count = sum("allocation_in_future" in a.flags for a in c.asns)
    f.invalid_ip_count = q.ips_invalid
    f.duplicates_removed_count = q.duplicates_removed
    f.collection_issue_count = sum(i.stage == "collection" for i in c.issues)
    f.cleaning_issue_count = sum(i.stage == "cleaning" for i in c.issues)
    f.issue_counts = dict(sorted(Counter(i.error_type for i in c.issues).items()))
    return f


def extract_features(cleaned: CleanedCollection) -> InfrastructureFeatures:
    observed = cleaned.collected_at.date()
    asn = _asn_features(cleaned, observed)
    return InfrastructureFeatures(
        schema_version=FEATURE_SCHEMA_VERSION, domain=cleaned.domain, dns_status=cleaned.dns_status,
        observed_at=cleaned.collected_at.isoformat(),
        ip=_ip_features(cleaned), asn=asn, network=_network_features(asn, cleaned),
        consistency=_consistency_features(cleaned))
