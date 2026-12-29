import json
from dataclasses import asdict
from datetime import datetime, timezone

from app.database.finding_store import save_findings
from app.database.repositories import AnalysisRepository
from modules.infrastructure.analyzers.config import AnalyzerConfig
from modules.infrastructure.analyzers.engine import analyze
from modules.infrastructure.analyzers.findings import SEVERITIES, severity_rank
from modules.infrastructure.analyzers.rules import RULES
from modules.infrastructure.features.extractor import extract_features
from modules.infrastructure.models import CleanAsn, CleanedCollection, CleanIP, CollectionIssue, DataQuality
from tests.fakes import FakeClient

AT = datetime(2026, 12, 12, 10, tzinfo=timezone.utc)
NOW = lambda: datetime(2026, 12, 12, 11, tzinfo=timezone.utc)


def ip(addr, cat="global", ttl=300, flags=None):
    v = 6 if ":" in addr else 4
    return CleanIP(addr, v, "AAAA" if v == 6 else "A", ttl, cat, flags or [])


def ok(addr, asn=13335, prefix="104.16.128.0/20", alloc="2014-03-28", name="CLOUDFLARENET", reg="arin", **kw):
    base = dict(asn=asn, origin_asns=[asn], asn_class="public", bgp_prefix=prefix, country_code="US", registry=reg,
                allocated_on=alloc, as_name=name)
    base.update(kw)
    return CleanAsn(addr, "ok", AT, **base)


def coll(ips, asns, status="resolved", issues=None, quality=None, domain="example.com"):
    return CleanedCollection(domain, AT, status, ips, asns, issues=issues or [], quality=quality or DataQuality())


def run(c, config=None):
    return analyze(c, extract_features(c), config, now=NOW)


def codes(a):
    return [f.code for f in a.findings]


def healthy():
    return coll([ip("104.16.132.229"), ip("2606:4700::6810:84e5")],
                [ok("104.16.132.229"), ok("2606:4700::6810:84e5", prefix="2606:4700::/32", alloc="2017-02-01")])


def test_healthy_dual_stack_yields_only_profile():
    a = run(healthy())
    assert codes(a) == ["INFRA_PROFILE"] and a.findings[0].severity == "info"
    assert "fiziksel konum değildir" in a.findings[0].rationale
    assert a.rules_evaluated == [r.code for r in RULES] and a.analyzed_at == NOW()


def test_nxdomain_only_info_no_risk_assumption():
    a = run(coll([], [], status="nxdomain"))
    assert codes(a) == ["DNS_NXDOMAIN"] and a.findings[0].severity == "info"


def test_no_addresses_and_dns_error():
    assert codes(run(coll([], [], status="no_addresses"))) == ["DNS_NO_ADDRESSES"]
    err = run(coll([], [], status="error", issues=[CollectionIssue("collection", "a.com", "timeout", "x")]))
    assert codes(err) == ["DNS_RESOLUTION_ERROR"]


def test_all_lookups_failed_is_info_only():
    c = coll([ip("8.8.8.8")], [CleanAsn("8.8.8.8", "error", AT, error_message="timeout: t", missing_fields=["asn"])])
    a = run(c)
    assert set(codes(a)) == {"ASN_LOOKUP_FAILED", "NO_IPV6"}               # ikisi de bilgi amaçlı
    assert all(f.severity == "info" for f in a.findings)                    # eksik veri risk değil
    failed = next(f for f in a.findings if f.code == "ASN_LOOKUP_FAILED")
    assert failed.details["errors"] == {"8.8.8.8": "timeout: t"}


def test_global_ip_not_found_is_low_but_private_skip_is_not():
    c = coll([ip("8.8.8.8"), ip("10.0.0.5", "private")],
             [CleanAsn("8.8.8.8", "not_found", AT, missing_fields=["asn"]),
              CleanAsn("10.0.0.5", "not_found", AT, missing_fields=["asn"])])
    a = run(c)
    f = next(x for x in a.findings if x.code == "ASN_NOT_ANNOUNCED_FOR_GLOBAL_IP")
    assert f.severity == "low" and f.affected == ["8.8.8.8"]


def test_non_global_ip_low_with_resolver_caveat():
    c = coll([ip("10.0.0.5", "private"), ip("127.0.0.1", "loopback")],
             [CleanAsn("10.0.0.5", "not_found", AT, missing_fields=["asn"]),
              CleanAsn("127.0.0.1", "not_found", AT, missing_fields=["asn"])])
    f = next(x for x in run(c).findings if x.code == "NON_GLOBAL_IP_IN_PUBLIC_DNS")
    assert f.severity == "low" and set(f.affected) == {"10.0.0.5", "127.0.0.1"}
    assert f.details["all_addresses_non_global"] is True and set(f.details["by_category"]) == {"private", "loopback"}
    assert "sinkhole" in f.rationale and "çözümleyici" in f.rationale
    assert not any(x.code == "ASN_NOT_ANNOUNCED_FOR_GLOBAL_IP" for x in run(c).findings)


def test_transition_not_counted_as_non_global_indicator():
    c = coll([ip("2002:808:808::1", "transition", flags=["transition_6to4"])],
             [CleanAsn("2002:808:808::1", "not_found", AT, missing_fields=["asn"])])
    cs = codes(run(c))
    assert "TRANSITION_OR_MAPPED_ADDRESS" in cs and "NON_GLOBAL_IP_IN_PUBLIC_DNS" not in cs


def test_non_public_asn_and_outside_prefix_low():
    c = coll([ip("1.1.1.1"), ip("9.9.9.9")],
             [ok("1.1.1.1", asn=64512, prefix="1.1.1.0/24", asn_class="private", flags=["asn_private"]),
              ok("9.9.9.9", asn=19281, prefix="149.112.0.0/16", flags=["ip_outside_prefix"])])
    a = run(c)
    by = {f.code: f for f in a.findings}
    assert by["NON_PUBLIC_ASN_ORIGIN"].severity == "low" and by["NON_PUBLIC_ASN_ORIGIN"].affected == ["1.1.1.1"]
    assert by["IP_OUTSIDE_REPORTED_PREFIX"].severity == "low" and by["IP_OUTSIDE_REPORTED_PREFIX"].details == {"9.9.9.9": "149.112.0.0/16"}


def test_multiple_asns_multi_origin_and_threshold():
    c = coll([ip("1.1.1.1"), ip("8.8.8.8")],
             [ok("1.1.1.1", asn=13335, origin_asns=[13335, 64501], prefix="1.1.1.0/24"),
              ok("8.8.8.8", asn=15169, prefix="8.8.8.0/24", name="GOOGLE")])
    a = run(c)
    assert {"MULTIPLE_ASNS", "MULTI_ORIGIN_ASN"} <= set(codes(a))
    # benzersiz ASN = {13335, 64501, 15169} = 3 (çoklu origin dahil)
    assert "MULTIPLE_ASNS" in codes(run(c, AnalyzerConfig(multiple_asn_threshold=3)))
    assert "MULTIPLE_ASNS" not in codes(run(c, AnalyzerConfig(multiple_asn_threshold=4)))


def test_no_ipv6_no_ipv4():
    assert "NO_IPV6" in codes(run(coll([ip("1.1.1.1")], [ok("1.1.1.1", prefix="1.1.1.0/24")])))
    assert "NO_IPV4" in codes(run(coll([ip("2606:4700::1111")], [ok("2606:4700::1111", prefix="2606:4700::/32")])))
    assert "NO_IPV6" not in codes(run(healthy()))


def test_short_ttl_and_threshold_config():
    c = coll([ip("1.1.1.1", ttl=30), ip("1.0.0.1", ttl=60)],
             [ok("1.1.1.1", prefix="1.1.1.0/24"), ok("1.0.0.1", prefix="1.0.0.0/24")])
    assert "SHORT_DNS_TTL" in codes(run(c))
    assert "SHORT_DNS_TTL" not in codes(run(c, AnalyzerConfig(short_ttl_seconds=45)))
    assert "SHORT_DNS_TTL" not in codes(run(coll([ip("1.1.1.1", ttl=None)], [ok("1.1.1.1", prefix="1.1.1.0/24")])))


def test_recent_allocation_threshold():
    c = coll([ip("1.1.1.1")], [ok("1.1.1.1", prefix="1.1.1.0/24", alloc="2026-11-01")])   # 41 gün
    assert "RECENT_PREFIX_ALLOCATION" in codes(run(c))
    assert "RECENT_PREFIX_ALLOCATION" not in codes(run(c, AnalyzerConfig(recent_allocation_days=30)))


def test_incomplete_and_inconsistent_metadata_info():
    c = coll([ip("1.1.1.1")], [ok("1.1.1.1", prefix="1.1.1.0/24", as_name=None, missing_fields=["as_name"],
                                  flags=["unknown_registry", "allocation_in_future"])])
    by = {f.code: f for f in run(c).findings}
    assert by["INCOMPLETE_ASN_METADATA"].severity == "info" and by["INCONSISTENT_REGISTRY_METADATA"].severity == "info"


def test_truncated_info():
    c = healthy(); c.issues = [CollectionIssue("collection", "example.com", "ip_limit_exceeded", "x")]
    assert "ANALYSIS_TRUNCATED" in codes(run(c))


def test_default_rules_never_exceed_low_and_all_have_rationale_basis():
    scenarios = [healthy(), coll([ip("10.0.0.5", "private")], [CleanAsn("10.0.0.5", "not_found", AT, missing_fields=["asn"])]),
                 coll([ip("8.8.8.8")], [CleanAsn("8.8.8.8", "error", AT, error_message="t", missing_fields=["asn"])])]
    for c in scenarios:
        for f in run(c).findings:
            assert severity_rank(f.severity) <= severity_rank("low"), f.code
            assert f.rationale and f.entity == "example.com" and f.severity in SEVERITIES and f.basis
            assert not f.is_anomaly                              # anomali tespiti Aşama 7
    assert all(r.severity in ("info", "low") for r in RULES)


def test_severity_override_and_validation():
    c = coll([ip("10.0.0.5", "private")], [CleanAsn("10.0.0.5", "not_found", AT, missing_fields=["asn"])])
    a = run(c, AnalyzerConfig(severity_overrides={"NON_GLOBAL_IP_IN_PUBLIC_DNS": "medium"}))
    assert a.findings[0].code == "NON_GLOBAL_IP_IN_PUBLIC_DNS" and a.findings[0].severity == "medium"   # sıralama: önce yüksek
    try:
        AnalyzerConfig(severity_overrides={"X": "urgent"}); ok_ = False
    except ValueError:
        ok_ = True
    assert ok_


def test_rule_codes_unique_and_documented():
    cs = [r.code for r in RULES]
    assert len(cs) == len(set(cs))
    assert all(r.title and r.description and r.category in ("data_quality", "characteristic", "indicator") for r in RULES)


def test_deterministic_and_json_serializable():
    a1, a2 = run(healthy()), run(healthy())
    assert asdict(a1) == asdict(a2)
    json.dumps(asdict(a1), default=str)


def test_no_geolocation_or_hosting_claims_in_rationales():
    banned = ("kötü amaçlı", "zararlı", "saldırı", "dolandırıcı")
    c = coll([ip("10.0.0.5", "private"), ip("1.1.1.1")],
             [CleanAsn("10.0.0.5", "not_found", AT, missing_fields=["asn"]),
              ok("1.1.1.1", asn=64512, asn_class="private", prefix="1.1.1.0/24")])
    for f in run(c).findings:
        assert not any(b in f.rationale.lower() for b in banned), f.code


def test_save_findings_rows():
    c = FakeClient(["findings", "analyses"])
    arow = AnalysisRepository(c).create("example.com")
    a = run(coll([ip("10.0.0.5", "private")], [CleanAsn("10.0.0.5", "not_found", AT, missing_fields=["asn"])]))
    rows = save_findings(c, arow["id"], a)
    assert len(rows) == len(a.findings) and all(r["analysis_id"] == arow["id"] and r["rule_version"] == "1.1" for r in rows)
    r = next(r for r in rows if r["code"] == "NON_GLOBAL_IP_IN_PUBLIC_DNS")
    assert r["severity"] == "low" and r["is_anomaly"] is False and r["details"]["affected"] == ["10.0.0.5"]
    assert r["details"]["basis"]


def test_asn_count_and_listed_asns_are_consistent_with_multi_origin():
    c = coll([ip("1.1.1.1")], [ok("1.1.1.1", prefix="1.1.1.0/24", origin_asns=[13335, 64501])])
    by = {f.code: f for f in run(c).findings}
    for code in ("MULTIPLE_ASNS", "INFRA_PROFILE"):
        assert by[code].affected == ["AS13335", "AS64501"], code
        assert "AS13335" in by[code].rationale and "AS64501" in by[code].rationale
    assert "2 farklı origin ASN" in by["MULTIPLE_ASNS"].rationale
