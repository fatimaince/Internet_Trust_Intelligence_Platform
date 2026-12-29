from datetime import date, datetime, timezone

from modules.infrastructure.cleaners.pipeline import clean_collection
from modules.infrastructure.models import AsnInfo, CollectionIssue, CollectionResult, ResolvedIP

T0 = datetime(2026, 12, 12, 10, tzinfo=timezone.utc)


def test_pipeline_end_to_end_quality_counters():
    raw = CollectionResult(
        "example.com", T0, "resolved",
        ips=[ResolvedIP("8.8.8.8", 4, "A", 300), ResolvedIP("8.8.8.8", 4, "A", 100),
             ResolvedIP("10.0.0.5", 4, "A", 300), ResolvedIP("bad", 4, "A", 1),
             ResolvedIP("2001:4860:4860:0:0:0:0:8888", 6, "AAAA", 300)],
        asns=[AsnInfo("8.8.8.8", "ok", T0, asn=15169, origin_asns=[15169], bgp_prefix="8.8.8.0/24",
                      country_code="us", registry="arin", allocated_on="2000-03-30", as_name="GOOGLE"),
              AsnInfo("10.0.0.5", "not_found", T0, error_message="skip"),
              AsnInfo("2001:4860:4860::8888", "error", T0, error_message="timeout: x")],
        issues=[CollectionIssue("collection", "2001:4860:4860::8888", "asn_lookup_error", "timeout: x")])
    c = clean_collection(raw, today=date(2026, 12, 12))
    q = c.quality
    assert [i.ip for i in c.ips] == ["8.8.8.8", "10.0.0.5", "2001:4860:4860::8888"]   # v4 önce, sonra v6
    assert (q.ips_received, q.ips_valid, q.ips_invalid, q.duplicates_removed, q.ips_non_global) == (5, 3, 1, 1, 1)
    assert (q.asn_ok, q.asn_not_found, q.asn_error, q.asn_missing_record) == (1, 1, 1, 0)
    assert q.unique_asns == 1 and q.unique_prefixes == 1 and q.asn_with_missing_fields == 2
    assert q.cleaning_issues == 1                          # yalnızca 'bad' IP
    assert len(c.issues) == 2                              # 1 toplama + 1 temizleme
    assert c.asns[0].country_code == "US"
    assert not hasattr(q, "confidence") and not hasattr(q, "risk_score")   # kalite ≠ skor


def test_pipeline_empty_result():
    c = clean_collection(CollectionResult("yok.example", T0, "nxdomain"))
    assert c.ips == [] and c.asns == [] and c.quality.ips_received == 0 and c.dns_status == "nxdomain"
