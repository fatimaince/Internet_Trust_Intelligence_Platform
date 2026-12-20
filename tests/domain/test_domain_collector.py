from uuid import uuid4

import pytest

from modules.domain.collector import DomainCollector
from modules.domain.providers.base import ProviderResult


class FakeProvider:
    def __init__(self, source, success=True, data=None):
        self.source = source
        self.success = success
        self.data = data

    def collect(self, domain):
        if self.success:
            default_data = {
                "rdap": {},
                "dns": {},
                "tls": {},
            }.get(self.source, {"certificates": []})

            return ProviderResult(
                source=self.source,
                success=True,
                data=self.data if self.data is not None else default_data,
            )

        return ProviderResult(
            source=self.source,
            success=False,
            data={},
            error="Test hatası",
        )


def create_collector(failed_sources=None):
    failed_sources = failed_sources or []

    return DomainCollector(
        rdap_provider=FakeProvider("rdap", "rdap" not in failed_sources),
        dns_provider=FakeProvider("dns", "dns" not in failed_sources),
        tls_provider=FakeProvider("tls", "tls" not in failed_sources),
        ct_provider=FakeProvider(
            "certificate_transparency",
            "certificate_transparency" not in failed_sources,
        ),
    )


def test_all_providers_success():
    collector = create_collector()
    result = collector.collect("example.com", str(uuid4()))

    assert result["envelope"]["collection_status"] == "success"
    assert len(result["envelope"]["sources"]) == 4


def test_one_provider_failure():
    collector = create_collector(["dns"])
    result = collector.collect("example.com", str(uuid4()))

    assert result["envelope"]["collection_status"] == "partial"
    assert "dns" not in result["envelope"]["sources"]


def test_all_providers_failure():
    collector = create_collector(
        ["rdap", "dns", "tls", "certificate_transparency"]
    )
    result = collector.collect("example.com", str(uuid4()))

    assert result["envelope"]["collection_status"] == "failed"
    assert result["envelope"]["sources"] == []


def test_invalid_assessment_id():
    collector = create_collector()

    with pytest.raises(ValueError):
        collector.collect("example.com", "gecersiz-id")


def test_provider_unexpected_exception():
    class BrokenProvider:
        def collect(self, domain):
            raise RuntimeError("Beklenmeyen hata")

    collector = DomainCollector(
        rdap_provider=BrokenProvider(),
        dns_provider=FakeProvider("dns"),
        tls_provider=FakeProvider("tls"),
        ct_provider=FakeProvider("certificate_transparency"),
    )

    result = collector.collect("example.com", str(uuid4()))

    assert result["envelope"]["collection_status"] == "partial"
    assert "rdap" not in result["envelope"]["sources"]
    assert "dns" in result["envelope"]["sources"]


def test_invalid_provider_data():
    collector = DomainCollector(
        rdap_provider=FakeProvider("rdap"),
        dns_provider=FakeProvider("dns", data={"INVALID": "data"}),
        tls_provider=FakeProvider("tls"),
        ct_provider=FakeProvider("certificate_transparency"),
    )

    result = collector.collect("example.com", str(uuid4()))

    assert result["envelope"]["collection_status"] == "partial"
    assert "dns" not in result["envelope"]["sources"]
