"""API hedef doğrulaması, URL gizliliği ve collector log güvenliği."""

import logging

import pytest

from modules.reputation import collector
from modules.reputation.providers import ProviderError
from modules.reputation.targets import InvalidTarget, parse_target
from tests.test_reputation_analysis_service import ASSESSMENT, load_service, provider
from tests.test_reputation_analysis_service import offline as offline


PRIVATE = "SyntheticPrivateMarker"
DETAIL = "SyntheticExceptionDetail"
FRAGMENT = "SyntheticFragmentMarker"


def assert_safe_logs(caplog, *markers):
    # Mesaj biçimlendirilmeden önce de log kaydında hassas veri kalmamalı.
    for record in caplog.records:
        assert not record.exc_info and not record.exc_text and not record.stack_info
    output = caplog.text + repr([vars(record) for record in caplog.records])
    for marker in markers:
        assert marker not in output
    assert "Traceback (most recent call last)" not in output


@pytest.mark.parametrize("error_type", [None, ProviderError, RuntimeError],
                         ids=["success", "provider-error", "unexpected-error"])
def test_collector_does_not_log_target_exception_or_traceback(caplog, error_type):
    target = f"https://example.test/{PRIVATE}?q=Ab"
    error = error_type(DETAIL) if error_type else None
    fake = provider("urlhaus", error=error)
    with caplog.at_level(logging.DEBUG):
        record, _ = collector.collect_with_evidence(target, str(ASSESSMENT), [fake])
    fake.lookup.assert_called_once()
    assert record["collection_status"] == ("failed" if error else "success")
    assert_safe_logs(caplog, DETAIL, PRIVATE, target)


def test_api_policy_does_not_change_shared_target_parser():
    value = f"https://user@example.test/Pay?token={PRIVATE}#{FRAGMENT}"
    parsed = parse_target(value)
    assert parsed.original == parsed.url == value
    assert parsed.host == "example.test"


@pytest.mark.parametrize(("target", "kind"), [
    ("example.test", "domain"),
    ("8.8.8.8", "ip"),
    ("2606:4700:4700::1111", "ip"),
    ("http://example.test:8080/Path", "url"),
    ("https://[2606:4700:4700::1111]/Pay", "url"),
])
def test_valid_public_target_reaches_provider_once(monkeypatch, target, kind):
    fake = provider("virustotal")
    service, factory = load_service(monkeypatch)
    response = service.run_reputation_analysis(target, providers=[fake])
    factory.assert_not_called()
    fake.lookup.assert_called_once()
    assert fake.lookup.call_args.args[0].type == kind
    assert response.collection_status == "success"


@pytest.mark.parametrize("target", [
    "", "   ", "localhost", "printer.local", "nodot",
    "10.0.0.1", "127.0.0.1", "169.254.1.2", "::1", "fd00::1", "fe80::1",
    "http://192.168.1.2/", "https://[::1]/", "http://[fd00::1]/",
    "ftp://example.test/a", "https:///missing", "http://[broken/",
    "http://example.test:abc", "https://example.test:65536", "http://example.test:-1",
    "-bad.example", "bad-.example", "bad..example", "bad host.example",
    "http://bad_host.example", "999.999.999.999",
    f"https://{PRIVATE}@example.test/",
    f"https://user:{PRIVATE}@example.test/",
    f"https://example.test/?token={PRIVATE}",
    f"https://example.test/?page=1&API_KEY={PRIVATE}",
    f"https://example.test/?access_token={PRIVATE}",
    f"https://example.test/?Password={PRIVATE}",
    f"https://example.test/?session={PRIVATE}",
    f"https://example.test/?signature={PRIVATE}",
    f"https://example.test/?%74oken={PRIVATE}",
    f"https://example.test/?api%5Fkey={PRIVATE}",
    f"https://example.test/?q=ok&ToKeN={PRIVATE}&q=again",
])
def test_invalid_target_precedes_factory_and_lookup(monkeypatch, caplog, target):
    fake = provider("openphish")
    service, factory = load_service(monkeypatch, built=[fake])
    with caplog.at_level(logging.DEBUG):
        for supplied in (None, [fake]):
            with pytest.raises(InvalidTarget):
                service.run_reputation_analysis(target, providers=supplied)
    factory.assert_not_called()
    fake.lookup.assert_not_called()
    markers = (PRIVATE, target) if target.strip() else (PRIVATE,)
    assert_safe_logs(caplog, *markers)


def test_fragment_removed_before_supports_and_lookup_without_case_loss(monkeypatch, caplog):
    service, _ = load_service(monkeypatch)
    fake = provider("virustotal")
    safe = "https://example.test/Pay/Case?q=AbC&lang=Tr"
    target = f"{safe}#{FRAGMENT}"
    with caplog.at_level(logging.DEBUG):
        response = service.run_reputation_analysis(target, providers=[fake])
    fake.lookup.assert_called_once()
    for call in [*fake.supports.call_args_list, fake.lookup.call_args]:
        parsed = call.args[0]
        assert parsed.original == parsed.url == safe
    assert response.module_result.entity == safe
    assert FRAGMENT not in response.model_dump_json()
    assert_safe_logs(caplog, FRAGMENT, safe)


@pytest.mark.parametrize("error_type", [ProviderError, RuntimeError])
@pytest.mark.parametrize("status", ["partial", "failed"])
def test_provider_errors_never_escape_to_response_or_logs(monkeypatch, caplog, error_type, status):
    service, _ = load_service(monkeypatch)
    error = error_type(f"{DETAIL} https://example.test/?token={PRIVATE}")
    providers = [provider("urlhaus", error=error)]
    if status == "partial":
        providers.append(provider("openphish"))
    target = f"https://example.test/Pay?q=Ab#{FRAGMENT}"
    with caplog.at_level(logging.DEBUG):
        response = service.run_reputation_analysis(target, providers=providers)
    assert response.collection_status == status
    assert response.error_code == f"collection_{status}"
    payload = response.model_dump_json()
    for marker in (PRIVATE, DETAIL, FRAGMENT, "Traceback (most recent call last)"):
        assert marker not in payload
    assert_safe_logs(caplog, PRIVATE, DETAIL, FRAGMENT, target.split("#")[0])
