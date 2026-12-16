
import socket
import httpx
import pytest

from modules.behavior import collector
from modules.behavior.targets import Target

@pytest.fixture
def mock_http(monkeypatch):
    """Gerçek internet bağlantısı olmadan HTTP yanıtlarını taklit eder."""

    original_client = httpx.Client

    def install(handler):
        transport = httpx.MockTransport(handler)

        def client_factory(*args, **kwargs):
            return original_client(
                *args,
                transport=transport,
                **kwargs
            )

        monkeypatch.setattr(
            collector.httpx,
            "Client",
            client_factory
        )

    monkeypatch.setattr(
        collector,
        "parse_target",
        lambda value: Target(
    original=value,
    url=value if "://" in value else f"https://{value}",
    host="example.com"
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

    mock_http(handler)

    record = collector.collect("https://example.com")

    assert record["collection_status"] == "success"
    assert record["raw_data"]["status_code"] == 200
    assert record["module"] == "behavior"


def test_http_404_is_successful_collection(mock_http):
    def handler(request):
        return httpx.Response(
            404,
            text="Not Found",
            request=request
        )

    mock_http(handler)

    record = collector.collect("https://example.com")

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

    mock_http(handler)

    record = collector.collect("https://example.com")

    raw = record["raw_data"]

    assert raw["https_enabled"] is True
    assert raw["security_headers"]["hsts"] == "max-age=31536000"
    assert raw["security_headers"]["csp"] == "default-src 'self'"
    assert raw["page_title"] == "Test Page"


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

    mock_http(handler)

    record = collector.collect("https://example.com")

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

    mock_http(handler)

    record = collector.collect("https://example.com")

    assert record["collection_status"] == "failed"
    assert record["raw_data"]["status_code"] is None
    assert record["error"] is not None


def test_body_limit_marks_partial(mock_http):
    def handler(request):
        return httpx.Response(
            200,
            content=b"A" * (collector.MAX_BODY_SIZE + 100),
            headers={"content-type": "text/plain"},
            request=request
        )

    mock_http(handler)

    record = collector.collect("https://example.com")

    assert record["collection_status"] == "partial"
    assert "1 MB" in record["error"]


def test_http_status_and_response_time(mock_http):
    def handler(request):
        return httpx.Response(
            200,
            text="OK",
            request=request
        )

    mock_http(handler)

    record = collector.collect("https://example.com")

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

    mock_http(handler)

    record = collector.collect("https://example.com")

    assert record["schema_version"] == "1.0"
    assert record["module"] == "behavior"
    assert record["collection_id"]
    assert record["assessment_id"]
    assert record["normalized_data"] is None
    assert record["analysis_result"] is None
