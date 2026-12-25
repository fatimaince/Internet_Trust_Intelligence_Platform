from modules.infrastructure.collectors.dns_collector import collect_addresses
from modules.infrastructure.collectors.errors import DnsNoData, DnsNotFound, DnsTimeout
from modules.infrastructure.collectors.transport import AddressAnswer
from tests.infrastructure.fakes_dns import FakeTransport

NOSLEEP = dict(sleep=lambda _: None)


def test_dual_stack_multiple_ips_and_dedupe():
    t = FakeTransport({
        ("example.com", "A"): AddressAnswer(["93.184.216.34", "93.184.216.35", "93.184.216.34"], 300),
        ("example.com", "AAAA"): AddressAnswer(["2606:2800:220:1:248:1893:25c8:1946"], 600),
    })
    out = collect_addresses("example.com", t, **NOSLEEP)
    assert out.status == "resolved" and not out.issues
    assert [(i.ip, i.version, i.record_type, i.ttl) for i in out.ips] == [
        ("93.184.216.34", 4, "A", 300), ("93.184.216.35", 4, "A", 300),
        ("2606:2800:220:1:248:1893:25c8:1946", 6, "AAAA", 600)]


def test_no_aaaa_is_normal_not_error():
    t = FakeTransport({("a.com", "A"): AddressAnswer(["8.8.8.8"], 60), ("a.com", "AAAA"): DnsNoData("x")})
    out = collect_addresses("a.com", t, **NOSLEEP)
    assert out.status == "resolved" and out.issues == []


def test_nxdomain():
    out = collect_addresses("yok.example", FakeTransport({}), **NOSLEEP)
    assert out.status == "nxdomain" and out.ips == []


def test_no_addresses_when_both_nodata():
    t = FakeTransport({("a.com", "A"): DnsNoData("x"), ("a.com", "AAAA"): DnsNoData("x")})
    assert collect_addresses("a.com", t, **NOSLEEP).status == "no_addresses"


def test_timeout_retried_then_recorded_as_issue():
    t = FakeTransport({("a.com", "A"): DnsTimeout("t"), ("a.com", "AAAA"): DnsTimeout("t")})
    out = collect_addresses("a.com", t, retry_attempts=3, **NOSLEEP)
    assert out.status == "error" and len(out.issues) == 2
    assert out.issues[0].error_type == "timeout"
    assert t.calls.count(("a.com", "A")) == 3


def test_partial_failure_keeps_ips():
    t = FakeTransport({("a.com", "A"): AddressAnswer(["8.8.8.8"], 60), ("a.com", "AAAA"): DnsTimeout("t")})
    out = collect_addresses("a.com", t, retry_attempts=1, **NOSLEEP)
    assert out.status == "resolved" and len(out.ips) == 1 and len(out.issues) == 1


def test_transient_then_success():
    t = FakeTransport({("a.com", "A"): [DnsTimeout("t"), AddressAnswer(["8.8.8.8"], 60)],
                       ("a.com", "AAAA"): DnsNoData("x")})
    assert collect_addresses("a.com", t, **NOSLEEP).status == "resolved"


def test_invalid_and_wrong_family_addresses_reported():
    t = FakeTransport({("a.com", "A"): AddressAnswer(["not-an-ip", "2001:db8::1", "8.8.8.8"], 60),
                       ("a.com", "AAAA"): DnsNotFound("x")})
    out = collect_addresses("a.com", t, **NOSLEEP)
    assert [i.ip for i in out.ips] == ["8.8.8.8"]
    assert {i.error_type for i in out.issues} == {"invalid_address", "address_family_mismatch"}
