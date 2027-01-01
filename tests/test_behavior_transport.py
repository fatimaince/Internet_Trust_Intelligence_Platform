from __future__ import annotations

import ssl

import httpcore
import httpx
import pytest

from modules.behavior.targets import Target
from modules.behavior.transport import HttpxPinnedTransport, _PinnedNetworkBackend


class _FakeStream:
    def __init__(self, peer_ip="8.8.8.8", peer_port=443):
        self.peer_ip = peer_ip
        self.peer_port = peer_port
        self.data = bytearray()
        self.request_data = bytearray()
        self.server_hostname = None
        self.ssl_context = None
        self.closed = False

    def get_extra_info(self, info):
        if info == "server_addr":
            return self.peer_ip, self.peer_port
        return None

    def write(self, data, timeout=None):
        self.request_data.extend(data)

    def read(self, max_bytes, timeout=None):
        if not self.data:
            self.data.extend(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
        result = bytes(self.data[:max_bytes])
        del self.data[:max_bytes]
        return result

    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        self.ssl_context = ssl_context
        self.server_hostname = server_hostname
        return self

    def close(self):
        self.closed = True


class _FakeBackend:
    def __init__(self, stream):
        self.stream = stream
        self.calls = []

    def connect_tcp(self, host, port, **kwargs):
        self.calls.append((host, port, kwargs))
        return self.stream

    def connect_unix_socket(self, *args, **kwargs):
        raise AssertionError("Unix socket path must not be used")

    def sleep(self, seconds):
        pass


def test_httpcore_contract_uses_pinned_ip_original_host_and_verified_tls():
    stream = _FakeStream()
    backend = _FakeBackend(stream)

    target = Target(
        original="https://site.example/path",
        url="https://site.example/path",
        host="site.example",
        resolved_addresses=("8.8.8.8",),
    )

    with HttpxPinnedTransport(network_backend_factory=lambda: backend).stream(
        target,
        timeout=1,
        headers={"User-Agent": "transport-contract-test"},
    ) as response:
        assert response.status_code == 200
        assert response.read() == b"ok"

    assert backend.calls[0][0:2] == ("8.8.8.8", 443)
    assert stream.server_hostname == "site.example"
    assert stream.ssl_context.verify_mode == ssl.CERT_REQUIRED
    assert stream.ssl_context.check_hostname is True
    assert b"host: site.example\r\n" in stream.request_data.lower()


def test_backend_rejects_actual_peer_ip_mismatch():
    stream = _FakeStream(peer_ip="127.0.0.1")
    backend = _FakeBackend(stream)
    pinned = _PinnedNetworkBackend(
        "site.example", 443, ("8.8.8.8",), backend=backend
    )

    with pytest.raises(httpcore.ConnectError, match="peer IP"):
        pinned.connect_tcp("site.example", 443)

    assert backend.calls[0][0] == "8.8.8.8"
    assert stream.closed is True


def test_backend_rejects_non_global_pinned_address():
    with pytest.raises(ValueError, match="global IP"):
        _PinnedNetworkBackend(
            "site.example", 443, ("127.0.0.1",)
        )


def test_httpcore_timeout_is_translated_to_httpx_timeout():
    class TimeoutBackend:
        def connect_tcp(self, host, port, **kwargs):
            raise httpcore.ConnectTimeout("connect timed out")

        def connect_unix_socket(self, *args, **kwargs):
            raise AssertionError("Unix socket path must not be used")

        def sleep(self, seconds):
            pass

    target = Target(
        original="https://site.example/path",
        url="https://site.example/path",
        host="site.example",
        resolved_addresses=("8.8.8.8",),
    )

    with pytest.raises(httpx.ConnectTimeout):
        with HttpxPinnedTransport(
            network_backend_factory=TimeoutBackend
        ).stream(
            target,
            timeout=0.1,
            headers={},
        ):
            pass


def test_slow_peer_cannot_reset_deadline(monkeypatch):
    from types import SimpleNamespace
    from modules.behavior import transport

    clock = [0.0]
    monkeypatch.setattr(transport, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    raw = _FakeStream()
    backend = _PinnedNetworkBackend("site.example", 443, ("8.8.8.8",), backend=_FakeBackend(raw))
    connection = backend.connect_tcp("site.example", 443, timeout=2)
    clock[0] = 1.0
    assert connection.read(1, timeout=2) == b"H"
    clock[0] = 2.0
    with pytest.raises(httpcore.ReadTimeout):
        connection.read(1, timeout=2)
    connection.close()
    assert raw.closed
