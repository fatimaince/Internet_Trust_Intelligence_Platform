"""Fixture'lar Team Cymru dokümantasyonundaki örnek yanıt biçimlerinden alınmıştır (canlı sorgu DEĞİL).
Canlı doğrulama: python -m scripts.collect_domain <domain>"""
from datetime import datetime, timezone
import ipaddress

from modules.infrastructure.collectors.cymru import (
    CymruAsnClient, CymruParseError, aggregate_network, origin_query_name, parse_asn_txt,
    parse_origin_txt, select_origin,
)
from modules.infrastructure.collectors.errors import DnsTemporaryFailure, DnsTimeout
from modules.infrastructure.collectors.transport import TxtAnswer
from tests.infrastructure.fakes_dns import FakeTransport

FIXED = datetime(2026, 12, 12, tzinfo=timezone.utc)
ORIGIN_TXT = '"23028 | 216.90.108.0/24 | US | arin | 1998-09-25"'
ASN_TXT = '"23028 | US | arin | 2002-01-04 | TEAM-CYMRU - Team Cymru Inc., US"'


def _client(responses, **kw):
    t = FakeTransport(responses)
    return t, CymruAsnClient(t, now=lambda: FIXED, sleep=lambda _: None, **kw)


def test_query_names():
    assert origin_query_name(ipaddress.ip_address("216.90.108.31")) == "31.108.90.216.origin.asn.cymru.com"
    full = origin_query_name(ipaddress.ip_address("2001:4860:b002::68"))
    assert full == ("8.6.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.b.0.6.8.4.1.0.0.2.origin6.asn.cymru.com")
    assert str(aggregate_network(ipaddress.ip_address("216.90.108.31"))) == "216.90.108.0/24"
    assert str(aggregate_network(ipaddress.ip_address("2001:4860:b002::68"))) == "2001:4860:b002::/64"


def test_parse_origin_and_asn():
    o = parse_origin_txt(ORIGIN_TXT)
    assert (o.origin_asns, o.prefix, o.country_code, o.registry, o.allocated) == (
        [23028], "216.90.108.0/24", "US", "arin", "1998-09-25")
    a = parse_asn_txt(ASN_TXT)
    assert (a.asn, a.as_name, a.org_name) == (23028, "TEAM-CYMRU", "Team Cymru Inc., US")
    assert parse_asn_txt('"15169 | US | arin | 2000-03-30 | GOOGLE, US"').org_name is None


def test_parse_errors():
    for bad in ['"abc | 1.0.0.0/8 | US | arin | 2000-01-01"', '"1 | not-a-prefix | US | arin | x"', '"1 | 2"',
                '"99999999999 | 1.0.0.0/8 | US | arin | 2000-01-01"']:
        try:
            parse_origin_txt(bad); ok = False
        except CymruParseError:
            ok = True
        assert ok, bad


def test_select_most_specific_and_moas():
    recs = [parse_origin_txt('"64500 | 1.1.0.0/16 | AU | apnic | 2011-08-11"'),
            parse_origin_txt('"13335 64501 | 1.1.1.0/24 | AU | apnic | 2011-08-11"'),
            parse_origin_txt('"64502 | 1.1.1.0/24 | AU | apnic | 2011-08-11"')]
    prefix, asns, _ = select_origin(recs)
    assert prefix == "1.1.1.0/24" and asns == [13335, 64501, 64502]


def test_lookup_ok_ipv4():
    t, c = _client({("31.108.90.216.origin.asn.cymru.com", "TXT"): TxtAnswer([ORIGIN_TXT], 14400),
                    ("AS23028.asn.cymru.com", "TXT"): TxtAnswer([ASN_TXT], 86400)})
    i = c.lookup("216.90.108.31")
    assert i.lookup_status == "ok" and i.asn == 23028 and i.origin_asns == [23028]
    assert (i.bgp_prefix, i.country_code, i.registry, i.allocated_on) == ("216.90.108.0/24", "US", "arin", "1998-09-25")
    assert (i.as_name, i.org_name) == ("TEAM-CYMRU", "Team Cymru Inc., US")
    assert i.collected_at == FIXED and i.warnings == []
    assert i.raw_origin == [ORIGIN_TXT.strip('"')] and i.raw_asn == ASN_TXT.strip('"')       # kanıt için ham satırlar
    assert i.query_name == "31.108.90.216.origin.asn.cymru.com"


def test_lookup_ok_ipv6():
    name = origin_query_name(ipaddress.ip_address("2001:4860:b002::68"))
    t, c = _client({(name, "TXT"): TxtAnswer(['"15169 | 2001:4860::/32 | US | arin | 2005-03-14"'], 14400),
                    ("AS15169.asn.cymru.com", "TXT"): TxtAnswer(['"15169 | US | arin | 2000-03-30 | GOOGLE, US"'], 86400)})
    i = c.lookup("2001:4860:b002::68")
    assert i.asn == 15169 and i.bgp_prefix == "2001:4860::/32" and i.as_name == "GOOGLE, US"


def test_same_24_uses_cache_single_query():
    t, c = _client({("31.108.90.216.origin.asn.cymru.com", "TXT"): TxtAnswer([ORIGIN_TXT], 14400),
                    ("AS23028.asn.cymru.com", "TXT"): TxtAnswer([ASN_TXT], 86400)})
    a, b = c.lookup("216.90.108.31"), c.lookup("216.90.108.40")
    assert a.asn == b.asn == 23028 and b.ip == "216.90.108.40"
    assert len(t.calls) == 2          # 1 origin + 1 AS açıklaması


def test_non_global_skipped_without_query():
    t, c = _client({})
    for ip in ["10.0.0.1", "192.168.1.5", "127.0.0.1", "100.64.0.1", "fe80::1", "::1"]:
        i = c.lookup(ip)
        assert i.lookup_status == "not_found" and "global" in i.error_message
    assert t.calls == []


def test_not_found_is_cached_negative():
    t, c = _client({})              # bilinmeyen isim -> NXDOMAIN
    assert c.lookup("8.8.8.8").lookup_status == "not_found"
    assert c.lookup("8.8.8.9").lookup_status == "not_found"
    assert len(t.calls) == 1


def test_timeout_retried_and_not_cached():
    key = ("8.8.8.8.origin.asn.cymru.com", "TXT")
    t, c = _client({key: DnsTimeout("t")}, retry_attempts=3)
    i = c.lookup("8.8.8.8")
    assert i.lookup_status == "error" and "timeout" in i.error_message
    assert t.calls.count(key) == 3
    c.lookup("8.8.8.8")
    assert t.calls.count(key) == 6      # hata önbelleğe alınmadı


def test_servfail_error_status():
    t, c = _client({("8.8.8.8.origin.asn.cymru.com", "TXT"): DnsTemporaryFailure("s")}, retry_attempts=1)
    assert c.lookup("8.8.8.8").lookup_status == "error"


def test_unparseable_response_is_error():
    t, c = _client({("8.8.8.8.origin.asn.cymru.com", "TXT"): TxtAnswer(['"garbage"'], 60)})
    i = c.lookup("8.8.8.8")
    assert i.lookup_status == "error" and "ayrıştırılamadı" in i.error_message


def test_description_failure_is_non_fatal():
    t, c = _client({("31.108.90.216.origin.asn.cymru.com", "TXT"): TxtAnswer([ORIGIN_TXT], 14400),
                    ("AS23028.asn.cymru.com", "TXT"): DnsTimeout("t")}, retry_attempts=1)
    i = c.lookup("216.90.108.31")
    assert i.lookup_status == "ok" and i.asn == 23028 and i.as_name is None
    assert any("açıklaması alınamadı" in w for w in i.warnings)


def test_moas_warning():
    t, c = _client({("1.1.1.1.origin.asn.cymru.com", "TXT"): TxtAnswer(['"13335 64501 | 1.1.1.0/24 | AU | apnic | 2011-08-11"'], 60),
                    ("AS13335.asn.cymru.com", "TXT"): TxtAnswer(['"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"'], 60)})
    i = c.lookup("1.1.1.1")
    assert i.origin_asns == [13335, 64501] and i.asn == 13335
    assert any("Birden fazla origin" in w for w in i.warnings)


def test_cache_not_reused_when_ip_outside_cached_prefix():
    """/24 önbelleği, daha spesifik (/25) prefix'li komşu IP'ye yanlış prefix taşımamalı."""
    t, c = _client({
        ("20.0.8.8.origin.asn.cymru.com", "TXT"): TxtAnswer(['"64500 | 8.8.0.0/25 | US | arin | 2000-01-01"'], 60),
        ("200.0.8.8.origin.asn.cymru.com", "TXT"): TxtAnswer(['"64501 | 8.8.0.128/25 | US | arin | 2000-01-01"'], 60),
        ("AS64500.asn.cymru.com", "TXT"): TxtAnswer(['"64500 | US | arin | 2000-01-01 | A - A"'], 60),
        ("AS64501.asn.cymru.com", "TXT"): TxtAnswer(['"64501 | US | arin | 2000-01-01 | B - B"'], 60)})
    a = c.lookup("8.8.0.20")
    b = c.lookup("8.8.0.200")
    assert (a.asn, a.bgp_prefix) == (64500, "8.8.0.0/25")
    assert (b.asn, b.bgp_prefix) == (64501, "8.8.0.128/25")     # önbellekten yanlış taşınmadı
