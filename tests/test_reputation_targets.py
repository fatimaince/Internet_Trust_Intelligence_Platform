import pytest

from modules.reputation.targets import InvalidTarget, parse_target


@pytest.mark.parametrize("value,type_,host", [
    ("example.com", "domain", "example.com"),
    ("  Example.COM. ", "domain", "example.com"),
    ("8.8.8.8", "ip", "8.8.8.8"),
    ("2606:4700:4700::1111", "ip", "2606:4700:4700::1111"),
    ("https://Evil.example/login?x=1", "url", "evil.example"),
    ("http://[2606:4700:4700::1111]/a", "url", "2606:4700:4700::1111"),
    ("bücher.example", "domain", "xn--bcher-kva.example"),
])
def test_parse(value, type_, host):
    t = parse_target(value)
    assert (t.type, t.host) == (type_, host)
    assert t.original == value.strip()


@pytest.mark.parametrize("value", [
    "", "localhost", "http://localhost:8000/admin", "127.0.0.1", "10.0.0.5",
    "192.168.1.1", "http://169.254.169.254/latest/meta-data", "printer.local",
    "ftp://example.com/file", "nodot",
])
def test_blocked_or_invalid(value):
    with pytest.raises(InvalidTarget):
        parse_target(value)
