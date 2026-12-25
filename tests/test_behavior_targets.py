"""Tests for Behavior target parsing and host validation."""

import socket

import pytest

from modules.behavior.targets import (
    InvalidTarget,
    normalize_host,
    parse_target,
)


@pytest.fixture
def public_dns(monkeypatch):
    """Resolve test domains to a documentation-independent public IP."""
    def fake_getaddrinfo(host, port, type=socket.SOCK_STREAM):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port))
        ]

    monkeypatch.setattr(
        "modules.behavior.targets.socket.getaddrinfo",
        fake_getaddrinfo,
    )


def test_parse_https_url_with_path_and_query(public_dns):
    target = parse_target("https://Example.COM/path?q=1#section")

    assert target.host == "example.com"
    assert target.url == "https://example.com/path?q=1"
    assert target.original == "https://Example.COM/path?q=1#section"
    assert target.resolved_addresses == ("8.8.8.8",)


def test_parse_domain_without_scheme_defaults_to_https(public_dns):
    target = parse_target("example.com")

    assert target.url == "https://example.com/"


def test_parse_http_url(public_dns):
    target = parse_target("http://example.com")

    assert target.url == "http://example.com/"


@pytest.mark.parametrize("value", ["", "   ", None])
def test_empty_target_is_rejected(value):
    with pytest.raises(InvalidTarget):
        parse_target(value)


@pytest.mark.parametrize(
    "value",
    [
        "ftp://example.com",
        "file://example.com/path",
        "javascript:alert(1)",
    ],
)
def test_unsupported_schemes_are_rejected(value):
    with pytest.raises(InvalidTarget):
        parse_target(value)


@pytest.mark.parametrize(
    "value",
    [
        "http://localhost",
        "http://localhost.localdomain",
        "http://printer.local",
        "http://service.internal",
        "http://router.lan",
        "http://device.home.arpa",
    ],
)
def test_local_hostnames_are_rejected(value):
    with pytest.raises(InvalidTarget):
        parse_target(value)


@pytest.mark.parametrize(
    "value",
    [
        "http://127.0.0.1",
        "http://10.0.0.1",
        "http://192.168.1.1",
        "http://169.254.1.1",
        "http://[::1]",
        "http://[fc00::1]",
    ],
)
def test_non_global_ip_addresses_are_rejected(value):
    with pytest.raises(InvalidTarget):
        parse_target(value)


@pytest.mark.parametrize(
    "value",
    [
        "http://example.com:8080",
        "https://example.com:8443",
    ],
)
def test_non_standard_ports_are_rejected(value):
    with pytest.raises(InvalidTarget):
        parse_target(value)


def test_url_credentials_are_rejected(public_dns):
    with pytest.raises(InvalidTarget):
        parse_target("https://user:password@example.com")


def test_invalid_domain_label_is_rejected():
    with pytest.raises(InvalidTarget):
        normalize_host("-bad.example")


def test_single_label_domain_is_rejected():
    with pytest.raises(InvalidTarget):
        normalize_host("intranet")


def test_dns_resolution_failure_is_rejected(monkeypatch):
    def fail_dns(host, port, type=socket.SOCK_STREAM):
        raise socket.gaierror("name or service not known")

    monkeypatch.setattr(
        "modules.behavior.targets.socket.getaddrinfo",
        fail_dns,
    )

    with pytest.raises(InvalidTarget, match="DNS"):
        parse_target("https://does-not-resolve.example")


def test_mixed_public_and_private_dns_answers_are_rejected(monkeypatch):
    def mixed_dns(host, port, type=socket.SOCK_STREAM):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
        ]

    monkeypatch.setattr(
        "modules.behavior.targets.socket.getaddrinfo",
        mixed_dns,
    )

    with pytest.raises(InvalidTarget, match="127.0.0.1"):
        parse_target("https://mixed.example")


def test_empty_username_marker_is_rejected(public_dns):
    """A URL containing @ must not bypass the user-info prohibition."""
    with pytest.raises(InvalidTarget):
        parse_target("https://@example.com")
