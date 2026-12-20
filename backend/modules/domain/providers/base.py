
"""Domain veri sağlayıcıları için ortak temel sınıf ve sonuç yapısı."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from inspect import isabstract
from typing import Any

from modules.domain.targets import normalize_domain


DEFAULT_TIMEOUT = 10

ALLOWED_SOURCES = {
    "rdap",
    "dns",
    "tls",
    "certificate_transparency",
}


@dataclass(frozen=True)
class ProviderResult:
    """Bir veri sağlayıcısının toplama sonucunu temsil eder."""

    source: str
    success: bool
    data: dict[str, Any]
    error: str | None = None
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Başarılı ve başarısız sonuçların tutarlılığını kontrol eder."""
        if not self.source or not isinstance(self.source, str):
            raise ValueError("Source boş olmayan bir metin olmalıdır.")

        if not isinstance(self.success, bool):
            raise ValueError("Success boolean olmalıdır.")

        if not isinstance(self.data, dict):
            raise ValueError("Data bir dictionary olmalıdır.")

        if self.success and self.error is not None:
            raise ValueError("Başarılı sonuç hata bilgisi içeremez.")

        if not self.success and (
            not isinstance(self.error, str) or not self.error.strip()
        ):
            raise ValueError("Başarısız sonuç hata açıklaması içermelidir.")

        if not isinstance(self.warnings, tuple) or any(
            not isinstance(warning, str) for warning in self.warnings
        ):
            raise ValueError("Warnings metinlerden oluşan bir tuple olmalıdır.")


class BaseDomainProvider(ABC):
    """Domain verilerini farklı kaynaklardan toplayan sağlayıcıların temeli."""

    source_name: str
    timeout: int | float = DEFAULT_TIMEOUT

    def __init_subclass__(cls, **kwargs: Any) -> None:
        """Alt sınıfların kaynak adlarını tanımlamasını zorunlu kılar."""
        super().__init_subclass__(**kwargs)

        if not isabstract(cls):
            source = cls.__dict__.get("source_name")

            if source not in ALLOWED_SOURCES:
                raise TypeError(
                    f"{cls.__name__} geçerli bir source_name tanımlamalıdır."
                )

    def __init__(self, timeout: int | float = DEFAULT_TIMEOUT) -> None:
        """Sağlayıcıyı belirtilen zaman aşımı değeriyle başlatır."""
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout <= 0
        ):
            raise ValueError("Timeout pozitif bir sayı olmalıdır.")

        self.timeout = timeout

    def collect(self, domain: str) -> ProviderResult:
        """Domain verisini toplar ve beklenmeyen hataları yakalar."""
        try:
            normalized_domain = normalize_domain(domain)
            result = self._collect(normalized_domain)

            if not isinstance(result, ProviderResult):
                raise TypeError(
                    "Provider _collect() bir ProviderResult döndürmelidir."
                )

            if result.source != self.source_name:
                raise ValueError(
                    "Sonuç kaynağı sağlayıcının source_name değeriyle eşleşmelidir."
                )

            return result

        except Exception as exc:
            return self._failure(f"{type(exc).__name__}: {exc}")

    @abstractmethod
    def _collect(self, domain: str) -> ProviderResult:
        """Alt sınıfta ilgili kaynaktan veri toplama işlemini gerçekleştirir."""
        ...

    def _success(
        self,
        data: dict[str, Any],
        warnings: tuple[str, ...] = (),
    ) -> ProviderResult:
        """Toplanan verileri ve varsa kısmi toplama uyarılarını sonuç olarak döndürür."""
        return ProviderResult(
            source=self.source_name,
            success=True,
            data=data,
            warnings=warnings,
        )

    def _failure(self, error: str) -> ProviderResult:
        """Başarısız veri toplama sonucu oluşturur."""
        return ProviderResult(
            source=self.source_name,
            success=False,
            data={},
            error=error,
        )
