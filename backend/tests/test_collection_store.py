from datetime import datetime, timezone

from app.database.collection_store import persist_collection, resolve_source_ids
from app.database.repositories import EvidenceSourceRepository
from app.infrastructure.models import AsnInfo, CollectionIssue, CollectionResult, ResolvedIP
from tests.fakes import FakeClient

AT = datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)
TABLES = ["evidence_sources", "ip_addresses", "asn_records", "collection_errors"]


def _client(with_sources=True):
    c = FakeClient(TABLES)
    if with_sources:
        r = EvidenceSourceRepository(c)
        r.register("dns", "DNS"); r.register("team_cymru_dns", "Cymru")
    return c


def _result():
    return CollectionResult("a.com", AT, "resolved",
        ips=[ResolvedIP("8.8.8.8", 4, "A", 60), ResolvedIP("2001:4860:4860::8888", 6, "AAAA", 60)],
        asns=[AsnInfo("8.8.8.8", "ok", AT, asn=15169, origin_asns=[15169], bgp_prefix="8.8.8.0/24",
                      country_code="US", registry="arin", as_name="GOOGLE"),
              AsnInfo("2001:4860:4860::8888", "error", AT, error_message="timeout: x")],
        issues=[CollectionIssue("collection", "2001:4860:4860::8888", "asn_lookup_error", "timeout: x")])


def test_persist_writes_rows_with_source_and_time():
    c = _client()
    summary = persist_collection(c, "AID", _result())
    assert summary == {"ips": 2, "asn_records": 2, "issues": 1}
    ips, asns = c.store["ip_addresses"], c.store["asn_records"]
    ids = resolve_source_ids(c)
    assert all(r["source_id"] == ids["dns"] and r["collected_at"] == AT.isoformat() for r in ips)
    assert all(r["source_id"] == ids["team_cymru_dns"] for r in asns)
    assert asns[0]["ip_address_id"] == ips[0]["id"] and asns[1]["ip_address_id"] == ips[1]["id"]
    assert asns[0]["asn"] == 15169 and asns[1]["asn"] is None and asns[1]["lookup_status"] == "error"
    assert c.store["collection_errors"][0]["error_type"] == "asn_lookup_error"


def test_missing_source_raises_clear_error():
    try:
        persist_collection(_client(with_sources=False), "AID", _result()); raised = False
    except LookupError as exc:
        raised = "008" in str(exc)
    assert raised
