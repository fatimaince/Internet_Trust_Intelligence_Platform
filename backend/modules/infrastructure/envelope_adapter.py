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
        blocking_issues = [issue for issue in cleaned.issues if issue.error_type != "asn_warning"]
        if cleaned.dns_status == "error":
            status = "failed"
        elif blocking_issues or cleaned.dns_status != "resolved":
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
