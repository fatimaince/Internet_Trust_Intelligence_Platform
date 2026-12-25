from datetime import date, datetime, timedelta, timezone

from modules.infrastructure.cleaners.asn_cleaner import classify_asn, clean_asns
from modules.infrastructure.models import AsnInfo, CleanIP

T0 = datetime(2026, 12, 12, 10, tzinfo=timezone.utc)
TODAY = date(2026, 12, 12)


def cip(ip="8.8.8.8", v=4):
    return CleanIP(ip, v, "A" if v == 4 else "AAAA", 60, "global")


def ok(ip="8.8.8.8", **kw):
    base = dict(asn=15169, origin_asns=[15169], bgp_prefix="8.8.8.0/24", country_code="US", registry="arin",
                allocated_on="2000-03-30", as_name="GOOGLE", org_name="Google LLC, US")
    base.update(kw)
    return AsnInfo(ip, "ok", T0, **base)


def run(infos, ips=None):
    return clean_asns(infos, ips or [cip()], today=TODAY)


def test_classify_asn():
    expected = {0: "reserved", 23456: "as_trans", 15169: "public", 64496: "documentation", 64511: "documentation",
                64512: "private", 65534: "private", 65535: "reserved", 65536: "documentation",
                65551: "documentation", 65552: "reserved", 131071: "reserved", 131072: "public",
                4199999999: "public", 4200000000: "private", 4294967294: "private", 4294967295: "reserved"}
    for n, c in expected.items():
        assert classify_asn(n) == c, n


def test_clean_ok_record_normalizes():
    (a,), issues, _ = run([ok(country_code=" us ", registry="RIPE", as_name="  GOOGLE \n LLC\t", org_name="  ")])
    assert (a.country_code, a.registry, a.as_name, a.org_name) == ("US", "ripencc", "GOOGLE LLC", None)
    assert a.asn_class == "public" and a.missing_fields == []
    assert issues == []


def test_missing_fields_listed_not_guessed():
    (a,), _, _ = run([ok(as_name=None, country_code="USA", registry=None, allocated_on=None)])
    assert a.country_code is None and a.registry is None
    assert set(a.missing_fields) == {"as_name", "country_code", "registry", "allocated_on"}
    assert a.lookup_status == "ok" and a.asn == 15169


def test_not_found_and_error_pass_through_as_missing():
    infos = [AsnInfo("8.8.8.8", "not_found", T0, error_message="yok")]
    (a,), issues, _ = run(infos)
    assert a.lookup_status == "not_found" and a.asn is None and a.missing_fields == ["asn"] and issues == []


def test_invalid_asn_becomes_error():
    for bad in (-5, 5_000_000_000, "x", True):
        (a,), issues, _ = run([ok(asn=bad, origin_asns=[bad])])
        assert a.lookup_status == "error" and a.asn is None, bad
        assert any(i.error_type == "invalid_asn" for i in issues)


def test_asn_not_in_origin_list_inconsistent():
    (a,), issues, _ = run([ok(asn=999, origin_asns=[15169, 13335])])
    assert a.asn == 15169 and a.origin_asns == [15169, 13335] and "multiple_origin_asns" in a.flags
    assert any(i.error_type == "asn_origin_inconsistent" for i in issues)


def test_private_asn_flagged():
    (a,), _, _ = run([ok(asn=64512, origin_asns=[64512])])
    assert a.asn_class == "private" and "asn_private" in a.flags


def test_prefix_family_mismatch_and_outside():
    (a,), issues, _ = run([ok(bgp_prefix="2001:4860::/32")])
    assert a.bgp_prefix is None and issues[0].error_type == "prefix_family_mismatch"
    (b,), issues, _ = run([ok(bgp_prefix="9.9.9.0/24")])
    assert b.bgp_prefix == "9.9.9.0/24" and "ip_outside_prefix" in b.flags
    (c,), issues, _ = run([ok(bgp_prefix="garbage")])
    assert c.bgp_prefix is None and issues[0].error_type == "invalid_prefix"


def test_allocation_date_validation():
    (a,), issues, _ = run([ok(allocated_on="2000-13-45")])
    assert a.allocated_on is None and issues[0].error_type == "invalid_allocation_date"
    (b,), _, _ = run([ok(allocated_on=(TODAY + timedelta(days=5)).isoformat())])
    assert "allocation_in_future" in b.flags


def test_duplicates_keep_best_orphans_and_missing():
    err = AsnInfo("8.8.8.8", "error", T0, error_message="t")
    good = ok()
    other = ok("1.1.1.1")
    ips = [cip("8.8.8.8"), cip("9.9.9.9")]
    out, issues, stats = clean_asns([err, good, other, AsnInfo("zzz", "ok", T0)], ips, today=TODAY)
    assert [a.ip for a in out] == ["8.8.8.8"] and out[0].lookup_status == "ok"
    assert stats == {"received": 4, "duplicates": 1, "orphans": 2, "missing_record": 1}
    assert {i.error_type for i in issues} == {"asn_record_orphan", "asn_record_missing"}


def test_invalid_lookup_status_marked_error():
    (a,), issues, _ = run([AsnInfo("8.8.8.8", "weird", T0)])
    assert a.lookup_status == "error" and issues[0].error_type == "invalid_lookup_status"


def test_ipv6_record():
    ips = [cip("2001:4860:4860::8888", 6)]
    (a,), issues, _ = run([ok("2001:4860:4860::8888", bgp_prefix="2001:4860::/32")], ips)
    assert a.bgp_prefix == "2001:4860::/32" and issues == []
