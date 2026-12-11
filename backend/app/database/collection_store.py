"""CollectionResult'ı veritabanına yazar (IP, ASN, kaynak ve zaman bilgisiyle)."""
from typing import Any

from app.database.repositories import (
    AsnRecordRepository, CollectionErrorRepository, EvidenceSourceRepository, IpAddressRepository,
)
from app.infrastructure.models import CollectionResult

DNS_SOURCE_CODE = "dns"
ASN_SOURCE_CODE = "team_cymru_dns"


def resolve_source_ids(client: Any) -> dict[str, str]:
    repo = EvidenceSourceRepository(client)
    ids = {}
    for code in (DNS_SOURCE_CODE, ASN_SOURCE_CODE):
        row = repo.get_by_code(code)
        if not row:
            raise LookupError(f"'{code}' kaynağı evidence_sources tablosunda yok; migration'ları (006, 008) çalıştırın.")
        ids[code] = row["id"]
    return ids


def persist_collection(client: Any, analysis_id: str, result: CollectionResult) -> dict:
    ids = resolve_source_ids(client)
    at = result.collected_at.isoformat()

    ip_rows = [{
        "analysis_id": analysis_id, "ip_address": r.ip, "ip_version": r.version,
        "record_type": r.record_type, "ttl": r.ttl, "source_id": ids[DNS_SOURCE_CODE], "collected_at": at,
    } for r in result.ips]
    inserted_ips = IpAddressRepository(client).add_many(ip_rows)
    if len(inserted_ips) != len(ip_rows):
        raise RuntimeError("IP kayıtlarının eklenmesi eksik döndü.")
    id_by_ip = {r.ip: row["id"] for r, row in zip(result.ips, inserted_ips)}

    asn_rows = []
    for info in result.asns:
        if info.ip not in id_by_ip:
            continue
        asn_rows.append({
            "analysis_id": analysis_id, "ip_address_id": id_by_ip[info.ip], "asn": info.asn,
            "origin_asns": info.origin_asns or None, "as_name": info.as_name, "org_name": info.org_name,
            "bgp_prefix": info.bgp_prefix, "registry": info.registry, "country_code": info.country_code,
            "allocated_on": info.allocated_on, "lookup_status": info.lookup_status,
            "error_message": (info.error_message or "")[:1000] or None,
            "source_id": ids[ASN_SOURCE_CODE], "collected_at": info.collected_at.isoformat(),
        })
    AsnRecordRepository(client).add_many(asn_rows)

    err_rows = [{"analysis_id": analysis_id, "stage": i.stage, "entity": i.entity,
                 "error_type": i.error_type, "message": i.message[:1000]} for i in result.issues]
    CollectionErrorRepository(client).add_many(err_rows)
    return {"ips": len(ip_rows), "asn_records": len(asn_rows), "issues": len(err_rows)}
