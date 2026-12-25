from modules.infrastructure.cleaners.ip_cleaner import classify_ip, clean_ips, parse_ip
from modules.infrastructure.models import ResolvedIP
import ipaddress


def R(ip, v=4, rt="A", ttl=300):
    return ResolvedIP(ip, v, rt, ttl)


def test_normalize_dedupe_min_ttl_and_sort():
    ips, issues, stats = clean_ips([
        R("2001:4860:4860:0:0:0:0:8888", 6, "AAAA", 600),
        R(" 8.8.8.8 ", ttl=300), R("1.1.1.1"), R("8.8.8.8", ttl=60)])
    assert [c.ip for c in ips] == ["1.1.1.1", "8.8.8.8", "2001:4860:4860::8888"]   # v4 önce, sıralı
    assert ips[1].ttl == 60                                                       # yinelenende min TTL
    assert stats == {"received": 4, "invalid": 0, "duplicates": 1} and issues == []


def test_invalid_ips_dropped_with_issue():
    ips, issues, stats = clean_ips([R("999.1.1.1"), R(None), R("01.2.3.4"), R("8.8.8.8")])
    assert [c.ip for c in ips] == ["8.8.8.8"] and stats["invalid"] == 3
    assert {i.error_type for i in issues} == {"invalid_ip"} and all(i.stage == "cleaning" for i in issues)


def test_family_mismatch_dropped():
    ips, issues, _ = clean_ips([R("2001:4860:4860::8888", 6, "A"), R("8.8.8.8", 4, "AAAA")])
    assert ips == [] and [i.error_type for i in issues] == ["address_family_mismatch"] * 2


def test_zone_id_stripped_and_flagged():
    ips, _, _ = clean_ips([R("fe80::1%eth0", 6, "AAAA")])
    assert ips[0].ip == "fe80::1" and "zone_id_stripped" in ips[0].flags


def _cat(s):
    return classify_ip(ipaddress.ip_address(s))


def test_categories_ipv4():
    expected = {"8.8.8.8": "global", "1.1.1.1": "global", "10.0.0.1": "private", "172.16.5.5": "private",
                "192.168.1.1": "private", "127.0.0.1": "loopback", "169.254.1.1": "link_local",
                "224.0.0.1": "multicast", "100.64.0.1": "carrier_grade_nat", "192.0.2.1": "documentation",
                "198.51.100.7": "documentation", "198.18.0.1": "benchmarking", "0.0.0.0": "unspecified",
                "240.0.0.1": "reserved"}
    for ip, cat in expected.items():
        assert _cat(ip)[0] == cat, (ip, _cat(ip))


def test_categories_ipv6_and_flags():
    expected = {"2606:4700::1111": "global", "::1": "loopback", "fe80::1": "link_local", "fc00::1": "private",
                "fd12:3456::1": "private", "2001:db8::1": "documentation", "ff02::1": "multicast",
                "::": "unspecified"}
    for ip, cat in expected.items():
        assert _cat(ip)[0] == cat, (ip, _cat(ip))
    assert _cat("::ffff:10.0.0.1") == ("private", ["ipv4_mapped"])
    assert _cat("::ffff:8.8.8.8") == ("global", ["ipv4_mapped"])
    assert _cat("2002:808:808::1") == ("transition", ["transition_6to4"])
    assert _cat("2001:0:4136:e378::1") == ("transition", ["transition_teredo"])


def test_parse_ip_rejects_non_string():
    try:
        parse_ip(123); ok = False
    except ValueError:
        ok = True
    assert ok
