"""CleanedCollection'ı veritabanına yazar (IP, ASN, kaynak, zaman, kalite bilgisiyle).
Ham geçersiz değerler yazılmaz; atılanlar collection_errors tablosunda (stage='cleaning') izlenir."""
import dataclasses
from typing import Any

from app.database.repositories import (
    AnalysisRepository, AsnRecordRepository, CollectionErrorRepository, EvidenceSourceRepository,
    IpAddressRepository,
)
from modules.infrastructure.models import CleanedCollection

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


def persist_collection(client: Any, analysis_id: str, cleaned: CleanedCollection) -> dict:
    ids = resolve_source_ids(client)
    at = cleaned.collected_at.isoformat()

    ip_rows = [{
        "analysis_id": analysis_id, "ip_address": c.ip, "ip_version": c.version, "record_type": c.record_type,
        "ttl": c.ttl, "address_category": c.category, "flags": c.flags or None,
        "source_id": ids[DNS_SOURCE_CODE], "collected_at": at,
    } for c in cleaned.ips]
    inserted = IpAddressRepository(client).add_many(ip_rows)
    if len(inserted) != len(ip_rows):
        raise RuntimeError("IP kayıtlarının eklenmesi eksik döndü.")
    id_by_ip = {c.ip: row["id"] for c, row in zip(cleaned.ips, inserted)}

    asn_rows = [{
        "analysis_id": analysis_id, "ip_address_id": id_by_ip[a.ip], "asn": a.asn,
        "origin_asns": a.origin_asns or None, "asn_class": a.asn_class, "as_name": a.as_name,
        "org_name": a.org_name, "bgp_prefix": a.bgp_prefix, "registry": a.registry,
        "country_code": a.country_code, "allocated_on": a.allocated_on, "lookup_status": a.lookup_status,
        "error_message": a.error_message, "flags": a.flags or None, "missing_fields": a.missing_fields or None,
        "source_id": ids[ASN_SOURCE_CODE], "collected_at": a.collected_at.isoformat(),
    } for a in cleaned.asns if a.ip in id_by_ip]
    AsnRecordRepository(client).add_many(asn_rows)

    err_rows = [{"analysis_id": analysis_id, "stage": i.stage, "entity": i.entity,
                 "error_type": i.error_type, "message": i.message[:1000]} for i in cleaned.issues]
    CollectionErrorRepository(client).add_many(err_rows)

    AnalysisRepository(client).update(analysis_id, data_quality=dataclasses.asdict(cleaned.quality))
    return {"ips": len(ip_rows), "asn_records": len(asn_rows), "issues": len(err_rows)}
