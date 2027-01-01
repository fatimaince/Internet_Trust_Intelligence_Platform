
"""Domain provider temel sınıfı için birim testleri."""

import pytest

from modules.domain.providers.base import (
    BaseDomainProvider,
    ProviderResult,
)


class ExampleProvider(BaseDomainProvider):
    """Testlerde kullanılacak örnek sağlayıcı."""

    source_name = "rdap"

    def _collect(self, domain: str) -> ProviderResult:
        return self._success({"domain": domain})


class FailingProvider(BaseDomainProvider):
    """Hata durumunu test etmek için örnek sağlayıcı."""

    source_name = "dns"

    def _collect(self, domain: str) -> ProviderResult:
        raise RuntimeError("Test bağlantı hatası")


class InvalidResultProvider(BaseDomainProvider):
    """Geçersiz sonuç döndüren örnek sağlayıcı."""

    source_name = "tls"

    def _collect(self, domain: str) -> ProviderResult:
        return {"domain": domain}


class MismatchedSourceProvider(BaseDomainProvider):
    """Yanlış kaynak adıyla sonuç döndüren örnek sağlayıcı."""

    source_name = "rdap"

    def _collect(self, domain: str) -> ProviderResult:
        return ProviderResult(
            source="dns",
            success=True,
            data={"domain": domain},
        )


def test_provider_success():
    result = ExampleProvider().collect("example.com")

    assert result.success is True
    assert result.source == "rdap"
    assert result.data == {"domain": "example.com"}
    assert result.error is None


def test_provider_normalizes_domain():
    result = ExampleProvider().collect("HTTPS://EXAMPLE.COM/path")

    assert result.data["domain"] == "example.com"


def test_provider_catches_unexpected_error():
    result = FailingProvider().collect("example.com")

    assert result.success is False
    assert result.source == "dns"
    assert "RuntimeError" in result.error
    assert "Test bağlantı hatası" in result.error


def test_provider_rejects_invalid_domain():
    result = ExampleProvider().collect("invalid domain")

    assert result.success is False
    assert result.error is not None


def test_provider_rejects_invalid_timeout():
    for timeout in (0, -1, True, "10"):
        with pytest.raises(ValueError):
            ExampleProvider(timeout=timeout)


@pytest.mark.parametrize("timeout", [1, 2.5, 10])
def test_provider_accepts_valid_timeout(timeout):
    provider = ExampleProvider(timeout=timeout)

    assert provider.timeout == timeout


def test_provider_rejects_unknown_source_name():
    with pytest.raises(TypeError):

        class UnknownProvider(BaseDomainProvider):
            source_name = "unknown"

            def _collect(self, domain: str) -> ProviderResult:
                return self._success({})


def test_provider_requires_source_name():
    with pytest.raises(TypeError):

        class MissingSourceProvider(BaseDomainProvider):
            def _collect(self, domain: str) -> ProviderResult:
                return self._success({})


def test_provider_rejects_invalid_result_type():
    result = InvalidResultProvider().collect("example.com")

    assert result.success is False
    assert "ProviderResult" in result.error


def test_provider_rejects_mismatched_source():
    result = MismatchedSourceProvider().collect("example.com")

    assert result.success is False
    assert "source_name" in result.error


def test_provider_result_rejects_success_with_error():
    with pytest.raises(ValueError):
        ProviderResult(
            source="rdap",
            success=True,
            data={},
            error="Unexpected error",
        )


def test_provider_result_rejects_failure_without_error():
    with pytest.raises(ValueError):
        ProviderResult(
            source="rdap",
            success=False,
            data={},
        )


def test_provider_result_accepts_warnings():
    result = ProviderResult(
        source="dns",
        success=True,
        data={"A": ["192.0.2.1"]},
        warnings=("MX kaydı alınamadı.",),
    )

    assert result.success is True
    assert result.warnings == ("MX kaydı alınamadı.",)


def test_provider_result_is_frozen():
    result = ProviderResult(
        source="rdap",
        success=True,
        data={},
    )

    with pytest.raises(AttributeError):
        result.success = False


# --------------------------------------------------
# ProviderResult eksik doğrulama dalları
# --------------------------------------------------

@pytest.mark.parametrize("source", ["", 123, None])
def test_provider_result_rejects_invalid_source(source):
    with pytest.raises(ValueError, match="Source"):
        ProviderResult(
            source=source,
            success=True,
            data={},
        )


@pytest.mark.parametrize("success", [1, "true", None])
def test_provider_result_rejects_non_boolean_success(success):
    with pytest.raises(ValueError, match="Success"):
        ProviderResult(
            source="rdap",
            success=success,
            data={},
        )


@pytest.mark.parametrize("data", [None, [], "invalid"])
def test_provider_result_rejects_non_dictionary_data(data):
    with pytest.raises(ValueError, match="Data"):
        ProviderResult(
            source="rdap",
            success=True,
            data=data,
        )


@pytest.mark.parametrize(
    "warnings",
    [
        ["warning"],
        "warning",
        (123,),
    ],
)
def test_provider_result_rejects_invalid_warnings(warnings):
    with pytest.raises(ValueError, match="Warnings"):
        ProviderResult(
            source="rdap",
            success=True,
            data={},
            warnings=warnings,
        )


# --------------------------------------------------
# Soyut sağlayıcı sınıfı dalı
# --------------------------------------------------

def test_abstract_provider_can_omit_source_name():
    from abc import abstractmethod

    class AbstractIntermediateProvider(BaseDomainProvider):

        @abstractmethod
        def extra_method(self):
            ...

    assert AbstractIntermediateProvider.__abstractmethods__


def test_concrete_provider_can_extend_abstract_provider():
    from abc import abstractmethod

    class AbstractIntermediateProvider(BaseDomainProvider):

        @abstractmethod
        def extra_method(self):
            ...

    class ConcreteChildProvider(AbstractIntermediateProvider):
        source_name = "rdap"

        def _collect(self, domain: str) -> ProviderResult:
            return self._success({"domain": domain})

        def extra_method(self):
            return None

    result = ConcreteChildProvider().collect("example.com")

    assert result.success is True
    assert result.source == "rdap"
