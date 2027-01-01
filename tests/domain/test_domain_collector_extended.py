from uuid import uuid4
from unittest.mock import MagicMock

import pytest

from modules.domain.collector import DomainCollector
from modules.domain.providers.base import ProviderResult


def make_provider(result=None, error=None):
    provider = MagicMock()

    if error is not None:
        provider.collect.side_effect = error
    else:
        provider.collect.return_value = result

    return provider


def make_result(source, success=True, data=None, warnings=None, error=None):
    return ProviderResult(
        source=source,
        success=success,
        data=data or {},
        warnings=tuple(warnings or ()),
        error=error,
    )


def make_collector(rdap=None, dns=None, tls=None, ct=None):
    return DomainCollector(
        rdap_provider=rdap or make_provider(
            make_result("rdap")
        ),
        dns_provider=dns or make_provider(
            make_result("dns")
        ),
        tls_provider=tls or make_provider(
            make_result("tls")
        ),
        ct_provider=ct or make_provider(
            make_result("certificate_transparency")
        ),
    )


def test_collector_handles_provider_returning_wrong_object():
    collector = make_collector(
        rdap=make_provider({"unexpected": "dict"})
    )

    result = collector.collect("example.com", str(uuid4()))

    assert result["envelope"]["collection_status"] == "partial"
    assert any(
        "ProviderResult döndürülmedi" in error
        for error in result["envelope"]["error"].split("; ")
    )


def test_collector_handles_provider_source_mismatch():
    collector = make_collector(
        rdap=make_provider(make_result("dns"))
    )

    result = collector.collect("example.com", str(uuid4()))

    assert result["envelope"]["collection_status"] == "partial"
    assert "rdap" not in result["envelope"]["sources"]
    assert "ValueError" in result["envelope"]["error"]


def test_collector_handles_provider_exception():
    collector = make_collector(
        rdap=make_provider(error=RuntimeError("provider unavailable"))
    )

    result = collector.collect("example.com", str(uuid4()))

    assert result["envelope"]["collection_status"] == "partial"
    assert "RuntimeError" in result["envelope"]["error"]
    assert "provider unavailable" in result["envelope"]["error"]


def test_collector_returns_failed_when_all_providers_fail():
    collector = DomainCollector(
        rdap_provider=make_provider(error=RuntimeError("rdap error")),
        dns_provider=make_provider(error=RuntimeError("dns error")),
        tls_provider=make_provider(error=RuntimeError("tls error")),
        ct_provider=make_provider(
            error=RuntimeError("ct error")
        ),
    )

    result = collector.collect("example.com", str(uuid4()))

    assert result["envelope"]["collection_status"] == "failed"
    assert result["envelope"]["sources"] == []
    assert result["certificate_transparency"] is None


def test_collector_preserves_successful_provider_warnings():
    collector = make_collector(
        dns=make_provider(
            make_result(
                "dns",
                warnings=["AAAA record not found"],
            )
        )
    )

    result = collector.collect("example.com", str(uuid4()))

    assert result["warnings"]["dns"] == ["AAAA record not found"]


def test_collector_returns_certificate_transparency_data():
    ct_data = {"certificates": [{"serial_number": "123"}]}

    collector = make_collector(
        ct=make_provider(
            make_result(
                "certificate_transparency",
                data=ct_data,
            )
        )
    )

    result = collector.collect("example.com", str(uuid4()))

    assert result["certificate_transparency"] == ct_data


def test_update_raw_data_skips_failed_provider():
    raw_data = {}

    results = {
        "rdap": make_result(
            "rdap",
            success=False,
            error="RDAP unavailable",
        ),
        "dns": make_result("dns"),
        "tls": make_result("tls"),
    }

    errors = DomainCollector._update_raw_data(raw_data, results)

    assert any("RDAP unavailable" in error for error in errors) is False
    assert results["rdap"].success is False


@pytest.mark.parametrize(
    "source",
    ["rdap", "dns", "tls"],
)
def test_update_raw_data_converts_update_errors_to_provider_failures(
    source,
    monkeypatch,
):
    import modules.domain.collector as collector_module

    def fail_update(*args, **kwargs):
        raise ValueError("invalid provider data")

    update_name = {
        "rdap": "update_rdap_data",
        "dns": "update_dns_data",
        "tls": "update_tls_data",
    }[source]

    monkeypatch.setattr(
        collector_module,
        update_name,
        fail_update,
    )

    results = {
        "rdap": make_result("rdap"),
        "dns": make_result("dns"),
        "tls": make_result("tls"),
    }

    errors = DomainCollector._update_raw_data({}, results)

    assert results[source].success is False
    assert "ValueError" in results[source].error
    assert any(source in error for error in errors)


def test_collector_rejects_invalid_uuid():
    collector = make_collector()

    with pytest.raises(
        ValueError,
        match="assessment_id geçerli bir UUID olmalıdır",
    ):
        collector.collect("example.com", "invalid-uuid")
