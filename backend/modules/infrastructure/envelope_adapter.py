from __future__ import annotations

from modules.infrastructure.models import CleanedCollection
from common.envelope import CollectionEnvelope, empty_raw_data


def build_envelopes(cleaned: CleanedCollection, assessment_id: str) -> list[dict]:
    records = []

    asns_by_ip = {item.ip: item for item in cleaned.asns}
    ips = cleaned.ips or [None]

    for ip in ips:
        raw = empty_raw_data("infrastructure")
        asn = asns_by_ip.get(ip.ip) if ip else None

        if ip:
            raw["ip_address"] = ip.ip

        if asn:
            raw["asn"] = asn.asn
            raw["organization"] = asn.org_name or asn.as_name
            raw["country"] = asn.country_code
            raw["network"] = asn.bgp_prefix

        status = "success"
        if cleaned.dns_status == "error":
            status = "failed"
        else:
            # These conditions are retained in collection_errors and the
            # confidence inputs, but do not invalidate an otherwise usable
            # infrastructure risk result.
            non_blocking = {"asn_warning", "ip_limit_exceeded"}
            blocking_issues = [
                issue for issue in cleaned.issues
                if issue.error_type not in non_blocking
            ]
            if cleaned.dns_status != "resolved" or blocking_issues:
                status = "partial"

        sources = ["dns"]
        if asn:
            sources.append("cymru")

        record = CollectionEnvelope(
            assessment_id=assessment_id,
            module="infrastructure",
            target=cleaned.domain,
            sources=sources,
            collection_status=status,
            raw_data=raw,
        ).model_dump()

        records.append(record)

    return records
