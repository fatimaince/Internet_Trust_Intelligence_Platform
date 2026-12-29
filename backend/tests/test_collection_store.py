from datetime import date, datetime, timezone

from app.database.collection_store import persist_collection, resolve_source_ids
from app.database.repositories import AnalysisRepository, EvidenceSourceRepository
from modules.infrastructure.cleaners.pipeline import clean_collection
from modules.infrastructure.models import AsnInfo, CollectionIssue, CollectionResult, ResolvedIP
from tests.fakes import FakeClient

AT = datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)
TABLES = ["evidence_sources", "ip_addresses", "asn_records", "collection_errors", "analyses"]


def _client(with_sources=True):
    c = FakeClient(TABLES)
    if with_sources:
        r = EvidenceSourceRepository(c)
        r.register("dns", "DNS"); r.register("team_cymru_dns", "Cymru")
    return c


def _cleaned():
    raw = CollectionResult("a.com", AT, "resolved",
        ips=[ResolvedIP("8.8.8.8", 4, "A", 60), ResolvedIP("2001:4860:4860::8888", 6, "AAAA", 60),
             ResolvedIP("nope", 4, "A", 1)],
        asns=[AsnInfo("8.8.8.8", "ok", AT, asn=15169, origin_asns=[15169], bgp_prefix="8.8.8.0/24",
                      country_code="US", registry="arin", as_name="GOOGLE", allocated_on="2000-03-30"),
              AsnInfo("2001:4860:4860::8888", "error", AT, error_message="timeout: x")],
        issues=[CollectionIssue("collection", "2001:4860:4860::8888", "asn_lookup_error", "timeout: x")])
    return clean_collection(raw, today=date(2026, 12, 12))


def test_persist_writes_cleaned_rows_with_source_time_and_quality():
    c = _client()
    a = AnalysisRepository(c).create("a.com")
    summary = persist_collection(c, a["id"], _cleaned())
    assert summary == {"ips": 2, "asn_records": 2, "issues": 2}
    ips, asns = c.store["ip_addresses"], c.store["asn_records"]
    ids = resolve_source_ids(c)
    assert [r["ip_address"] for r in ips] == ["8.8.8.8", "2001:4860:4860::8888"]       # geçersiz 'nope' yazılmadı
    assert all(r["source_id"] == ids["dns"] and r["collected_at"] == AT.isoformat() for r in ips)
    assert ips[0]["address_category"] == "global"
    assert all(r["source_id"] == ids["team_cymru_dns"] for r in asns)
    assert asns[0]["ip_address_id"] == ips[0]["id"] and asns[0]["asn"] == 15169 and asns[0]["asn_class"] == "public"
    assert asns[1]["asn"] is None and asns[1]["lookup_status"] == "error" and asns[1]["missing_fields"] == ["asn"]
    assert {e["stage"] for e in c.store["collection_errors"]} == {"collection", "cleaning"}
    dq = AnalysisRepository(c).get(a["id"])["data_quality"]
    assert dq["ips_received"] == 3 and dq["ips_invalid"] == 1 and dq["asn_ok"] == 1


def test_missing_source_raises_clear_error():
    c = _client(with_sources=False)
    a = AnalysisRepository(c).create("a.com")
    try:
        persist_collection(c, a["id"], _cleaned()); raised = False
    except LookupError as exc:
        raised = "008" in str(exc)
    assert raised
