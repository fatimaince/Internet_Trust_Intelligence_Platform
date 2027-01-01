import dns.exception
import dns.resolver
import pytest

from modules.domain.providers.dns import DNSProvider


class FakeAnswer:
    def __init__(self, value, preference=None):
        self.value = value
        self.preference = preference
        self.exchange = FakeAnswerValue(value)

    def to_text(self):
        return self.value


class FakeAnswerValue:
    def __init__(self, value):
        self.value = value

    def to_text(self):
        return self.value


class FakeResolver:
    def __init__(self, responses):
        self.responses = responses
        self.timeout = None
        self.lifetime = None

    def resolve(self, domain, record_type, lifetime=None):
        result = self.responses.get(record_type)

        if isinstance(result, type) and issubclass(result, Exception):
            raise result("test DNS error")

        if isinstance(result, Exception):
            raise result

        if result is None:
            raise dns.resolver.NoAnswer

        return result


@pytest.fixture
def successful_resolver():
    return FakeResolver({
        "A": [FakeAnswer("192.0.2.1")],
        "AAAA": [FakeAnswer("2001:db8::1")],
        "NS": [FakeAnswer("ns1.example.com.")],
        "MX": [FakeAnswer("mail.example.com.", preference=10)],
        "TXT": [FakeAnswer('"v=spf1 -all"')],
    })


def test_collects_all_dns_records(successful_resolver):
    result = DNSProvider(resolver=successful_resolver).collect("example.com")

    assert result.success is True
    assert result.source == "dns"
    assert result.data["A"] == ["192.0.2.1"]
    assert result.data["AAAA"] == ["2001:db8::1"]
    assert result.data["NS"] == ["ns1.example.com."]
    assert result.data["MX"] == ["10 mail.example.com."]
    assert result.data["TXT"] == ['"v=spf1 -all"']


def test_missing_record_does_not_stop_collection():
    resolver = FakeResolver({
        "A": [FakeAnswer("192.0.2.1")],
        "AAAA": None,
        "NS": [FakeAnswer("ns1.example.com.")],
        "MX": None,
        "TXT": [FakeAnswer('"test=value"')],
    })

    result = DNSProvider(resolver=resolver).collect("example.com")

    assert result.success is True
    assert result.data["A"] == ["192.0.2.1"]
    assert result.data["AAAA"] == []
    assert result.data["NS"] == ["ns1.example.com."]
    assert result.data["MX"] == []
    assert len(result.warnings) == 2


def test_nxdomain_returns_failure():
    resolver = FakeResolver({"A": dns.resolver.NXDOMAIN()})

    result = DNSProvider(resolver=resolver).collect("example.com")

    assert result.success is False
    assert "mevcut değil" in result.error


def test_timeout_does_not_stop_other_queries():
    resolver = FakeResolver({
        "A": dns.exception.Timeout(),
        "AAAA": [FakeAnswer("2001:db8::1")],
    })

    result = DNSProvider(resolver=resolver).collect("example.com")

    assert result.success is True
    assert result.data["A"] == []
    assert result.data["AAAA"] == ["2001:db8::1"]


def test_all_empty_records_returns_failure():
    resolver = FakeResolver({
        "A": None,
        "AAAA": None,
        "NS": None,
        "MX": None,
        "TXT": None,
    })

    result = DNSProvider(resolver=resolver).collect("example.com")

    assert result.success is False
    assert "Hiçbir DNS kaydı" in result.error


def test_timeout_is_configured():
    resolver = FakeResolver({})
    provider = DNSProvider(timeout=5, resolver=resolver)

    assert resolver.timeout == 5
    assert resolver.lifetime == 5


def test_mx_record_format():
    answer = FakeAnswer("mail.example.com.", preference=20)

    assert DNSProvider._format_record(answer, "MX") == "20 mail.example.com."


def test_no_nameservers_adds_warning_and_continues_collection():
    resolver = FakeResolver({
        "A": dns.resolver.NoNameservers(),
        "AAAA": [FakeAnswer("2001:db8::1")],
    })

    result = DNSProvider(resolver=resolver).collect("example.com")

    assert result.success is True
    assert result.data["A"] == []
    assert result.data["AAAA"] == ["2001:db8::1"]
    assert any("DNS sunucusu yanıt vermedi" in w for w in result.warnings)



def test_generic_dns_exception_adds_warning_and_continues_collection():
    class FakeGenericDNSException(dns.exception.DNSException):
        pass

    resolver = FakeResolver({
        "A": FakeGenericDNSException("invalid DNS response"),
        "AAAA": [FakeAnswer("2001:db8::1")],
    })

    result = DNSProvider(resolver=resolver).collect("example.com")

    assert result.success is True
    assert result.data["A"] == []
    assert result.data["AAAA"] == ["2001:db8::1"]
    assert result.warnings
    assert "başarısız" in result.warnings[0]
