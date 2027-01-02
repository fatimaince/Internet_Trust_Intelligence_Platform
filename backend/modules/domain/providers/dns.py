

"""DNS üzerinden domain kayıtlarını toplayan sağlayıcı."""

from typing import Any

import dns.exception
import dns.resolver

from modules.domain.providers.base import BaseDomainProvider, ProviderResult


DNS_RECORD_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "DS")


class DNSProvider(BaseDomainProvider):
    """Domain için herkese açık DNS kayıtlarını toplar."""

    source_name = "dns"

    def __init__(
        self,
        timeout: int | float = 10,
        resolver: dns.resolver.Resolver | None = None,
    ) -> None:
        """DNS sağlayıcısını başlatır."""
        super().__init__(timeout)

        self.resolver = (
            resolver if resolver is not None
            else dns.resolver.Resolver()
        )
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout

    def _collect(self, domain: str) -> ProviderResult:
        """Desteklenen DNS kayıt türlerini sorgular."""
        data: dict[str, list[str]] = {
            record_type: [] for record_type in DNS_RECORD_TYPES
        }
        warnings: list[str] = []

        for record_type in DNS_RECORD_TYPES:
            try:
                answers = self.resolver.resolve(
                    domain,
                    record_type,
                    lifetime=self.timeout,
                )

                data[record_type] = [
                    self._format_record(answer, record_type)
                    for answer in answers
                ]

            except dns.resolver.NoAnswer:
                # DS sorgusunda NoAnswer, DNSSEC DS kaydının bulunmadığını
                # gösterir; bu normal bir sonuçtur, sağlayıcı uyarısı değildir.
                if record_type != "DS":
                    warnings.append(
                        f"{record_type} kaydı bulunamadı."
                    )

            except dns.resolver.NXDOMAIN:
                return self._failure(
                    f"{domain} DNS üzerinde mevcut değil."
                )

            except dns.resolver.NoNameservers:
                if record_type == "DS":
                    data.pop("DS", None)
                warnings.append(
                    f"{record_type} sorgusu için DNS sunucusu yanıt vermedi."
                )

            except dns.exception.Timeout:
                if record_type == "DS":
                    data.pop("DS", None)
                warnings.append(
                    f"{record_type} sorgusu zaman aşımına uğradı."
                )

            except dns.exception.DNSException as exc:
                if record_type == "DS":
                    data.pop("DS", None)
                warnings.append(
                    f"{record_type} sorgusu başarısız: {type(exc).__name__}"
                )

        if not any(data.values()):
            return self._failure(
                "Hiçbir DNS kaydı toplanamadı."
            )

        return self._success(
            data=data,
            warnings=tuple(warnings),
        )

    @staticmethod
    def _format_record(answer: Any, record_type: str) -> str:
        """DNS yanıtını metin biçimine dönüştürür."""
        if record_type == "MX":
            return (
                f"{answer.preference} "
                f"{answer.exchange.to_text()}"
            )

        return answer.to_text()
