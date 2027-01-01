"""Behavior için test edilebilir, IP sabitlemeli HTTP taşıma katmanı."""

from __future__ import annotations

import ipaddress
import ssl
import time
from contextlib import contextmanager
from typing import Callable, ContextManager, Iterator, Mapping, Optional, Protocol
from urllib.parse import urlsplit

import httpcore
import httpx

from .targets import InvalidTarget, Target


class BehaviorTransport(Protocol):
    """Collector'ın ihtiyaç duyduğu tek HTTP taşıma işlemi."""

    def stream(
        self,
        target: Target,
        *,
        timeout: float,
        headers: Mapping[str, str],
    ) -> ContextManager[httpx.Response]: ...


class _DeadlineStream(httpcore.NetworkStream):
    """Prevent a slow peer from resetting its timeout on each socket operation."""

    def __init__(self, stream, deadline: float):
        self.stream = stream
        self.deadline = deadline

    def _budget(self, timeout, error):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise error("HTTP collection deadline reached")
        return min(timeout, remaining) if timeout is not None else remaining

    def read(self, max_bytes, timeout=None):
        return self.stream.read(max_bytes, timeout=self._budget(timeout, httpcore.ReadTimeout))

    def write(self, buffer, timeout=None):
        self.stream.write(buffer, timeout=self._budget(timeout, httpcore.WriteTimeout))

    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        self.stream = self.stream.start_tls(
            ssl_context, server_hostname=server_hostname,
            timeout=self._budget(timeout, httpcore.ConnectTimeout),
        )
        return self

    def get_extra_info(self, info):
        return self.stream.get_extra_info(info)

    def close(self):
        self.stream.close()


class _PinnedNetworkBackend(httpcore.NetworkBackend):
    """Tek bir hostname/port için doğrulanmış IP'lere TCP bağlantısı kurar."""

    def __init__(
        self,
        host: str,
        port: int,
        addresses: tuple[str, ...],
        backend: Optional[httpcore.NetworkBackend] = None,
    ):
        if not addresses:
            raise InvalidTarget(f"Doğrulanmış IP adresi bulunamadı: {host}")
        self._host = host.lower().rstrip(".")
        self._port = port
        parsed_addresses = tuple(ipaddress.ip_address(x) for x in addresses)
        if any(not address.is_global for address in parsed_addresses):
            raise InvalidTarget("Yalnızca global IP adreslerine bağlantı kurulabilir")
        self._addresses = tuple(str(address) for address in parsed_addresses)
        self._backend = backend or httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options=None,
    ):
        normalized_host = host.decode("ascii") if isinstance(host, bytes) else host
        if normalized_host.lower().rstrip(".") != self._host or port != self._port:
            raise httpcore.ConnectError(
                "HTTP connection target did not match the validated DNS target"
            )

        last_error = None
        deadline = time.monotonic() + timeout if timeout is not None else None
        for address in self._addresses:
            if deadline is not None:
                timeout = deadline - time.monotonic()
                if timeout <= 0:
                    raise httpcore.ConnectTimeout("Connection budget exhausted")
            try:
                stream = self._backend.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_error = exc
                continue

            peer = stream.get_extra_info("server_addr")
            try:
                actual_ip = ipaddress.ip_address(str(peer[0]).split("%")[0])
            except (TypeError, IndexError, ValueError):
                stream.close()
                raise httpcore.ConnectError(
                    "Could not verify the connected peer IP address"
                )

            if actual_ip != ipaddress.ip_address(address):
                stream.close()
                raise httpcore.ConnectError(
                    "Connected peer IP did not match the validated address"
                )
            return _DeadlineStream(stream, deadline) if deadline is not None else stream

        if last_error is not None:
            raise last_error
        raise httpcore.ConnectError("No validated address could be connected")

    def connect_unix_socket(self, path: str, timeout=None, socket_options=None):
        raise httpcore.ConnectError("Unix socket connections are disabled")

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


class _HttpcoreResponseStream(httpx.SyncByteStream):
    def __init__(self, response: httpcore.Response):
        self._response = response

    def __iter__(self) -> Iterator[bytes]:
        try:
            yield from self._response.stream
        except httpcore.TimeoutException as exc:
            raise httpx.TimeoutException(str(exc)) from exc
        except httpcore.NetworkError as exc:
            raise httpx.NetworkError(str(exc)) from exc
        except httpcore.ProtocolError as exc:
            raise httpx.ProtocolError(str(exc)) from exc

    def close(self) -> None:
        self._response.close()


def _raise_httpx_transport_error(exc: Exception) -> None:
    mappings = (
        (httpcore.ConnectTimeout, httpx.ConnectTimeout),
        (httpcore.ReadTimeout, httpx.ReadTimeout),
        (httpcore.WriteTimeout, httpx.WriteTimeout),
        (httpcore.PoolTimeout, httpx.PoolTimeout),
        (httpcore.TimeoutException, httpx.TimeoutException),
        (httpcore.ConnectError, httpx.ConnectError),
        (httpcore.ReadError, httpx.ReadError),
        (httpcore.WriteError, httpx.WriteError),
        (httpcore.NetworkError, httpx.NetworkError),
        (httpcore.UnsupportedProtocol, httpx.UnsupportedProtocol),
        (httpcore.ProtocolError, httpx.ProtocolError),
    )
    for core_type, httpx_type in mappings:
        if isinstance(exc, core_type):
            raise httpx_type(str(exc)) from exc
    raise httpx.TransportError(str(exc)) from exc


class HttpxPinnedTransport:
    """HTTPX request/response adapter backed by an explicitly pinned HTTPCore pool.

    The request URL stays on the original hostname. The custom backend changes
    only the TCP destination and verifies the socket's actual peer IP. HTTPCore
    uses the original URL origin for Host, TLS SNI, and certificate validation.
    """

    def __init__(
        self,
        network_backend_factory: Optional[Callable[[], httpcore.NetworkBackend]] = None,
    ):
        self._network_backend_factory = network_backend_factory or httpcore.SyncBackend

    @contextmanager
    def stream(
        self,
        target: Target,
        *,
        timeout: float,
        headers: Mapping[str, str],
    ) -> Iterator[httpx.Response]:
        deadline = time.monotonic() + timeout
        parts = urlsplit(target.url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        backend = _PinnedNetworkBackend(
            target.host,
            port,
            target.resolved_addresses,
            backend=self._network_backend_factory(),
        )
        ssl_context = ssl.create_default_context()
        if ssl_context.verify_mode != ssl.CERT_REQUIRED or not ssl_context.check_hostname:
            raise RuntimeError("TLS certificate and hostname verification must stay enabled")

        pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            network_backend=backend,
            max_connections=1,
            max_keepalive_connections=0,
        )
        request = httpx.Request("GET", target.url, headers=headers)
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            pool.close()
            raise httpx.ConnectTimeout("HTTP collection deadline reached")
        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions={
                "timeout": {
                    "connect": timeout,
                    "read": timeout,
                    "write": timeout,
                    "pool": timeout,
                }
            },
        )

        response = None
        try:
            try:
                core_response = pool.handle_request(core_request)
            except (
                httpcore.TimeoutException,
                httpcore.NetworkError,
                httpcore.ProtocolError,
                httpcore.UnsupportedProtocol,
                httpcore.ProxyError,
            ) as exc:
                _raise_httpx_transport_error(exc)

            response = httpx.Response(
                status_code=core_response.status,
                headers=core_response.headers,
                stream=_HttpcoreResponseStream(core_response),
                extensions=core_response.extensions,
                request=request,
            )
            yield response
        finally:
            if response is not None:
                response.close()
            pool.close()
