"""Domain veri sağlayıcılarını çalıştıran ana toplayıcı."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any
from uuid import UUID

from common.envelope import CollectionEnvelope
from modules.domain.providers.base import ProviderResult
from modules.domain.providers.rdap import RDAPProvider
from modules.domain.providers.dns import DNSProvider
from modules.domain.providers.tls import TLSProvider
from modules.domain.providers.certificate_transparency import (
    CertificateTransparencyProvider,
)
from modules.domain.raw_data import (
    create_domain_raw_data,
    update_rdap_data,
    update_dns_data,
    update_tls_data,
)
from modules.domain.targets import parse_target


class DomainCollector:
    """Domain kaynaklarından veri toplayıp ortak envelope oluşturur."""

    def __init__(
        self,
        rdap_provider: Any = None,
        dns_provider: Any = None,
        tls_provider: Any = None,
        ct_provider: Any = None,
    ) -> None:
        self.providers = {
            "rdap": rdap_provider if rdap_provider is not None else RDAPProvider(),
            "dns": dns_provider if dns_provider is not None else DNSProvider(),
            "tls": tls_provider if tls_provider is not None else TLSProvider(),
            "certificate_transparency": (
                ct_provider
                if ct_provider is not None
                else CertificateTransparencyProvider(timeout=30)
            ),
        }

    def collect(
        self,
        target: str,
        assessment_id: str,
    ) -> dict[str, Any]:
        """Domain verilerini toplar ve doğrulanmış sonuç döndürür."""

        parsed_target = parse_target(target)
        domain = parsed_target.hostname

        try:
            assessment_id = str(UUID(assessment_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError(
                "assessment_id geçerli bir UUID olmalıdır."
            ) from exc

        results: dict[str, ProviderResult] = {}
        errors: list[str] = []
        warnings: dict[str, list[str]] = {}

        # Sağlayıcılar birbirinden bağımsız ağ çağrıları yapar; paralel çalışır.
        with ThreadPoolExecutor(max_workers=len(self.providers)) as pool:
            futures = {
                source: pool.submit(provider.collect, domain)
                for source, provider in self.providers.items()
            }

        for source, future in futures.items():
            try:
                result = future.result()

                if not isinstance(result, ProviderResult):
                    raise TypeError("ProviderResult döndürülmedi.")

                if result.source != source:
                    raise ValueError("Sağlayıcı kaynak adı eşleşmiyor.")

                results[source] = result

                if result.success and result.warnings:
                    warnings[source] = list(result.warnings)
                elif not result.success:
                    errors.append(f"{source}: {result.error}")

            except Exception as exc:
                results[source] = ProviderResult(
                    source=source,
                    success=False,
                    data={},
                    error=f"{type(exc).__name__}: {exc}",
                )
                errors.append(f"{source}: {type(exc).__name__}: {exc}")

        raw_data = create_domain_raw_data()

        errors.extend(self._update_raw_data(raw_data, results))

        successful_count = sum(
            result.success for result in results.values()
        )

        if successful_count == len(self.providers):
            status = "success"
        elif successful_count > 0:
            status = "partial"
        else:
            status = "failed"

        envelope = CollectionEnvelope(
            assessment_id=assessment_id,
            module="domain",
            target=domain,
            sources=[
                source
                for source, result in results.items()
                if result.success
            ],
            collection_status=status,
            raw_data=raw_data,
            error="; ".join(errors) if errors else None,
        )

        return {
            "envelope": envelope.model_dump(),
            "warnings": warnings,
            "certificate_transparency": (
                results["certificate_transparency"].data
                if results["certificate_transparency"].success
                else None
            ),
        }

    @staticmethod
    def _update_raw_data(
        raw_data: dict[str, Any],
        results: dict[str, ProviderResult],
    ) -> list[str]:
        """Sağlayıcı verilerini bağımsız olarak doğrular ve aktarır."""

        update_functions = {
            "rdap": lambda data: update_rdap_data(raw_data, **data),
            "dns": lambda data: update_dns_data(raw_data, data),
            "tls": lambda data: update_tls_data(raw_data, **data),
        }

        errors = []

        for source, update_function in update_functions.items():
            result = results[source]

            if not result.success:
                continue

            try:
                update_function(result.data)

            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"

                results[source] = ProviderResult(
                    source=source,
                    success=False,
                    data={},
                    error=error,
                )

                errors.append(f"{source}: {error}")

        return errors
