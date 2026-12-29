from modules.infrastructure.collectors.domain_input import normalize_domain
from modules.infrastructure.collectors.errors import InvalidDomainError


def _bad(v):
    try:
        normalize_domain(v)
    except InvalidDomainError:
        return True
    return False


def test_normalizes_case_space_trailing_dot():
    assert normalize_domain("  Example.COM. ") == "example.com"


def test_idn_converted_to_punycode():
    assert normalize_domain("bücher.de") == "xn--bcher-kva.de"


def test_rejects_invalid_inputs():
    for v in ["", "   ", "localhost", "http://example.com", "example.com/path", "a b.com",
              "exa_mple.com", "-bad.com", "bad-.com", "example..com", "1.2.3.4", "::1",
              "example.123", "a" * 64 + ".com", ("a." * 130) + "com", "user@example.com", None, 5]:
        assert _bad(v), v


def test_accepts_subdomain_and_hyphen():
    assert normalize_domain("my-app.sub.example.co.uk") == "my-app.sub.example.co.uk"
