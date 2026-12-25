from modules.infrastructure.collectors.cymru import CymruAsnClient
from modules.infrastructure.collectors.errors import DnsNoData, DnsTimeout, InvalidDomainError
from modules.infrastructure.collectors.service import InfrastructureCollector
from modules.infrastructure.collectors.transport import AddressAnswer, TxtAnswer
from tests.infrastructure.fakes_dns import FakeTransport


def _collector(responses, **kw):
    t = FakeTransport(responses)
    ns = lambda _: None
    return t, InfrastructureCollector(t, CymruAsnClient(t, sleep=ns, retry_attempts=1), retry_attempts=1, sleep=ns, **kw)


def test_end_to_end_with_private_ip_and_cymru():
    t, c = _collector({
        ("Example.com".lower(), "A"): AddressAnswer(["216.90.108.31", "10.0.0.5"], 300),
        ("example.com", "AAAA"): DnsNoData("x"),
        ("31.108.90.216.origin.asn.cymru.com", "TXT"): TxtAnswer(['"23028 | 216.90.108.0/24 | US | arin | 1998-09-25"'], 14400),
        ("AS23028.asn.cymru.com", "TXT"): TxtAnswer(['"23028 | US | arin | 2002-01-04 | TEAM-CYMRU - Team Cymru Inc., US"'], 86400),
    })
    r = c.collect("  Example.COM ")
    assert r.domain == "example.com" and r.dns_status == "resolved"
    assert [a.lookup_status for a in r.asns] == ["ok", "not_found"]
    assert r.issues == []


def test_invalid_domain_raises():
    _, c = _collector({})
    try:
        c.collect("http://x.com"); raised = False
    except InvalidDomainError:
        raised = True
    assert raised


def test_nxdomain_has_no_asn_lookups():
    t, c = _collector({})
    r = c.collect("yok.example")
    assert r.dns_status == "nxdomain" and r.ips == [] and r.asns == []


def test_asn_error_becomes_issue():
    t, c = _collector({
        ("a.com", "A"): AddressAnswer(["8.8.8.8"], 60), ("a.com", "AAAA"): DnsNoData("x"),
        ("8.8.8.8.origin.asn.cymru.com", "TXT"): DnsTimeout("t"),
    })
    r = c.collect("a.com")
    assert r.asns[0].lookup_status == "error"
    assert [i.error_type for i in r.issues] == ["asn_lookup_error"]


def test_ip_limit_enforced():
    addrs = [f"8.8.{i // 250}.{i % 250 + 1}" for i in range(25)]
    t, c = _collector({("a.com", "A"): AddressAnswer(addrs, 60), ("a.com", "AAAA"): DnsNoData("x")}, max_ips=20)
    r = c.collect("a.com")
    assert len(r.ips) == 20 and any(i.error_type == "ip_limit_exceeded" for i in r.issues)
