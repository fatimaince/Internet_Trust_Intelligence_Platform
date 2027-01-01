
from contextlib import contextmanager

import httpx
import pytest

from modules.behavior import collector
from modules.behavior.targets import Target

ASSESSMENT_ID = "11111111-1111-4111-8111-111111111111"


def collect_with_test_assessment(target, **kwargs):
    return collector.collect(target, assessment_id=ASSESSMENT_ID, **kwargs)


@pytest.fixture
def mock_http(monkeypatch):
    """Gerçek internet bağlantısı olmadan HTTP yanıtlarını taklit eder."""

    original_client = httpx.Client

    def install(handler):
        mock_transport = httpx.MockTransport(handler)

        class InjectedTransport:
            @contextmanager
            def stream(self, target, *, timeout, headers):
                with original_client(
                    transport=mock_transport,
                    timeout=timeout,
                    follow_redirects=False,
                    trust_env=False,
                    headers=headers,
                ) as client:
                    with client.stream("GET", target.url) as response:
                        yield response

        return InjectedTransport()

    monkeypatch.setattr(
        collector,
        "parse_target",
        lambda value: Target(
    original=value,
    url=value if "://" in value else f"https://{value}",
    host="example.com",
    resolved_addresses=("8.8.8.8",),
)
    )

    return install


def test_http_200_success(mock_http):
    def handler(request):
        return httpx.Response(
            200,
            text="Hello World",
            headers={"content-type": "text/plain"},
            request=request
        )

    transport = mock_http(handler)

    record = collect_with_test_assessment("https://example.com", transport=transport)

    assert record["collection_status"] == "success"
    assert record["raw_data"]["status_code"] == 200
    assert record["module"] == "behavior"
    assert record["sources"] == ["http_observation"]


def test_http_404_is_successful_collection(mock_http):
    def handler(request):
        return httpx.Response(
            404,
            text="Not Found",
            request=request
        )

    transport = mock_http(handler)

    record = collect_with_test_assessment("https://example.com", transport=transport)

    assert record["collection_status"] == "success"
    assert record["raw_data"]["status_code"] == 404


def test_security_headers_are_collected(mock_http):
    def handler(request):
        return httpx.Response(
            200,
            headers={
                "content-type": "text/html",
                "strict-transport-security":
                    "max-age=31536000",
                "content-security-policy":
                    "default-src 'self'"
            },
            text="<html><title>Test Page</title></html>",
            request=request
        )

    transport = mock_http(handler)

    record = collect_with_test_assessment("https://example.com", transport=transport)

    raw = record["raw_data"]

    assert raw["https_enabled"] is True
    assert raw["security_headers"]["hsts"] == "max-age=31536000"
    assert raw["security_headers"]["csp"] == "default-src 'self'"
    assert raw["page_title"] == "Test Page"
    assert record["sources"] == ["http_observation"]


def test_redirect_chain_is_collected(mock_http):
    def handler(request):
        if request.url.path == "/":
            return httpx.Response(
                302,
                headers={"location": "/final"},
                request=request
            )

        return httpx.Response(
            200,
            text="Final page",
            request=request
        )

    transport = mock_http(handler)

    record = collect_with_test_assessment("https://example.com", transport=transport)

    raw = record["raw_data"]

    assert record["collection_status"] == "success"
    assert raw["status_code"] == 200
    assert raw["redirect_count"] == 1
    assert raw["redirect_chain"][0]["status_code"] == 302


def test_connection_error_returns_failed(mock_http):
    def handler(request):
        raise httpx.ConnectError(
            "Connection failed",
            request=request
        )

    transport = mock_http(handler)

    record = collect_with_test_assessment("https://example.com", transport=transport)

    assert record["collection_status"] == "failed"
    assert record["raw_data"]["status_code"] is None
    assert record["error"] is not None
    assert record["sources"] == []


def test_body_limit_marks_partial(mock_http):
    def handler(request):
        return httpx.Response(
            200,
            content=b"A" * (collector.MAX_BODY_SIZE + 100),
            headers={"content-type": "text/plain"},
            request=request
        )

    transport = mock_http(handler)

    record = collect_with_test_assessment("https://example.com", transport=transport)

    assert record["collection_status"] == "partial"
    assert "1 MB" in record["error"]


def test_body_exactly_at_limit_is_not_truncated(mock_http):
    def handler(request):
        return httpx.Response(
            200,
            content=b"A" * collector.MAX_BODY_SIZE,
            headers={"content-type": "text/plain"},
            request=request,
        )

    transport = mock_http(handler)

    record = collect_with_test_assessment("https://example.com", transport=transport)

    assert record["collection_status"] == "success"
    assert record["error"] is None


@pytest.mark.parametrize("target", [None, "   ", "file:///etc/passwd"])
def test_invalid_target_returns_failed_envelope_without_raising(target):
    record = collect_with_test_assessment(target)

    assert record["collection_status"] == "failed"
    assert record["module"] == "behavior"
    expected_target = "(boş)" if target is None or not target.strip() else target
    assert record["target"] == expected_target
    assert record["raw_data"]["status_code"] is None
    if target is None or not target.strip() or target == "file:///etc/passwd":
        assert record["sources"] == []


def test_redirect_limit_keeps_last_observed_redirect(mock_http):
    def handler(request):
        next_path = {"/": "/second", "/second": "/third"}[request.url.path]
        return httpx.Response(
            302,
            headers={"location": next_path},
            request=request,
        )

    transport = mock_http(handler)

    record = collect_with_test_assessment(
        "https://example.com", max_redirects=1, transport=transport
    )
    raw = record["raw_data"]

    assert record["collection_status"] == "partial"
    assert raw["status_code"] == 302
    assert raw["redirect_count"] == 2
    assert raw["redirect_chain"][-1]["to"] == "https://example.com/third"
    assert "Maksimum yönlendirme" in record["error"]


def test_each_followed_redirect_uses_freshly_validated_addresses(monkeypatch):
    def resolve(value):
        host = value.split("/", 3)[2]
        address = "8.8.8.8" if host == "one.example" else "1.1.1.1"
        return Target(
            original=value,
            url=value,
            host=host,
            resolved_addresses=(address,),
        )

    monkeypatch.setattr(collector, "parse_target", resolve)

    class RedirectTransport:
        def __init__(self):
            self.addresses = []

        @contextmanager
        def stream(self, target, *, timeout, headers):
            self.addresses.append(target.resolved_addresses)
            location = "https://two.example/final" if target.host == "one.example" else None
            response = httpx.Response(
                302 if location else 200,
                headers={"location": location} if location else {},
                content=b"ok",
                request=httpx.Request("GET", target.url),
            )
            try:
                yield response
            finally:
                response.close()

    transport = RedirectTransport()
    record = collect_with_test_assessment(
        "https://one.example/start", transport=transport
    )

    assert record["collection_status"] == "success"
    assert transport.addresses == [("8.8.8.8",), ("1.1.1.1",)]


def test_http_status_and_response_time(mock_http):
    def handler(request):
        return httpx.Response(
            200,
            text="OK",
            request=request
        )

    transport = mock_http(handler)

    record = collect_with_test_assessment("https://example.com", transport=transport)

    raw = record["raw_data"]

    assert raw["status_code"] == 200
    assert raw["response_time_seconds"] >= 0


def test_record_uses_common_schema(mock_http):
    def handler(request):
        return httpx.Response(
            200,
            text="OK",
            request=request
        )

    transport = mock_http(handler)

    record = collect_with_test_assessment("https://example.com", transport=transport)

    assert record["schema_version"] == "1.0"
    assert record["module"] == "behavior"
    assert record["collection_id"]
    assert record["assessment_id"] == ASSESSMENT_ID
    assert record["normalized_data"] is None
    assert record["analysis_result"] is None


def test_collector_requires_assessment_id():
    with pytest.raises(TypeError, match="assessment_id"):
        collector.collect("https://example.com")


@pytest.mark.parametrize("assessment_id", ["", "   "])
def test_collector_rejects_empty_assessment_id_before_collection(assessment_id):
    with pytest.raises(ValueError, match="assessment_id"):
        collector.collect("https://example.com", assessment_id=assessment_id)


def test_collector_accepts_explicit_valid_assessment_id(mock_http):
    transport = mock_http(
        lambda request: httpx.Response(200, text="OK", request=request)
    )

    record = collector.collect(
        "https://example.com",
        assessment_id=ASSESSMENT_ID,
        transport=transport,
    )

    assert record["assessment_id"] == ASSESSMENT_ID


def test_partial_redirect_preserves_observed_hop(mock_http):
    def handler(request):
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "/next"}, request=request)
        raise httpx.ConnectError("test", request=request)

    result = collect_with_test_assessment("https://example.com/", transport=mock_http(handler))
    assert result["collection_status"] == "partial"
    assert result["raw_data"]["status_code"] is None
    assert result["raw_data"]["redirect_count"] == 1
    assert result["sources"] == ["http_observation"]


@pytest.mark.parametrize("value, retry", [
    ("example.test", True), ("https://example.test", False),
    ("example.test/path?token=private", False), ("http://example.test", False),
])
def test_fallback_only_on_bare_host_refusal(monkeypatch, value, retry):
    from modules.behavior import targets

    ports, calls = [], []

    def resolve(host, port):
        ports.append(port)
        return ("8.8.8.8",)

    class Refused:
        @contextmanager
        def stream(self, target, **kwargs):
            calls.append(target.url)
            if len(calls) == 1:
                raise httpx.ConnectError("connect") from ConnectionRefusedError()
            yield httpx.Response(200, content=b"", request=httpx.Request("GET", target.url))

    monkeypatch.setattr(targets, "resolve_allowed_addresses", resolve)
    record = collect_with_test_assessment(value, transport=Refused())
    if retry:
        assert calls == ["https://example.test/", "http://example.test/"]
        assert ports == [443, 80]
        assert record["raw_data"]["https_enabled"] is False
    else:
        assert len(calls) == 1 and record["collection_status"] == "failed"


def test_fallback_rejects_changed_private_dns(monkeypatch):
    import socket

    calls = []

    def resolve(host, port, **kwargs):
        address = "8.8.8.8" if port == 443 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

    class Refused:
        def stream(self, target, **kwargs):
            calls.append(target.url)
            raise ConnectionRefusedError()

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    result = collect_with_test_assessment("example.test", transport=Refused())
    assert result["collection_status"] == "failed" and calls == ["https://example.test/"]


def test_redirects_share_one_deadline(monkeypatch):
    from types import SimpleNamespace
    from modules.behavior import targets

    clock = [0.0]
    budgets = []
    monkeypatch.setattr(collector, "time", SimpleNamespace(
        monotonic=lambda: clock[0], perf_counter=lambda: clock[0],
    ))
    monkeypatch.setattr(targets, "resolve_allowed_addresses", lambda *_: ("8.8.8.8",))

    class Slow:
        @contextmanager
        def stream(self, target, *, timeout, **kwargs):
            budgets.append(timeout)
            clock[0] += 6
            yield httpx.Response(302, headers={"location": "/next"}, request=httpx.Request("GET", target.url))

    result = collect_with_test_assessment("example.test", timeout=10, transport=Slow())
    assert budgets == [10, 4]
    assert result["error"] == collector.TIME_LIMIT and result["collection_status"] == "partial"
