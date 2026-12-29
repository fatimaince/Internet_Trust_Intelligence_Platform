class InvalidDomainError(ValueError):
    """Geçersiz domain girdisi."""


class DnsError(Exception):
    kind = "dns_error"


class DnsNotFound(DnsError):
    kind = "nxdomain"


class DnsNoData(DnsError):
    kind = "no_data"


class DnsTimeout(DnsError):
    kind = "timeout"


class DnsTemporaryFailure(DnsError):
    """SERVFAIL, ulaşılamayan/reddeden sunucu vb. (geçici; yeniden denenebilir)."""
    kind = "temporary_failure"
