
"""HTTPS üzerinden domain TLS sertifikasını toplayan sağlayıcı."""

import socket
import ssl
from datetime import timezone
from typing import Any

from modules.domain.providers.base import BaseDomainProvider, ProviderResult


class TLSProvider(BaseDomainProvider):
    """Domainin herkese açık TLS sertifikasını toplar."""

    source_name = "tls"

    def _collect(self, domain: str) -> ProviderResult:
        """Domainin TLS sertifikasını alır."""
        try:
            context = ssl.create_default_context()

            with socket.create_connection(
                (domain, 443),
                timeout=self.timeout,
            ) as connection:
                with context.wrap_socket(
                    connection,
                    server_hostname=domain,
                ) as tls_connection:
                    certificate = tls_connection.getpeercert()

            if not certificate:
                return self._failure(
                    "TLS sertifikası alınamadı."
                )

            issuer = self._extract_issuer(
                certificate.get("issuer", ())
            )

            valid_from = self._format_date(
                certificate.get("notBefore")
            )
            valid_to = self._format_date(
                certificate.get("notAfter")
            )

            warnings: list[str] = []

            if issuer is None:
                warnings.append("Sertifika veren kurum bilgisi bulunamadı.")

            if valid_from is None:
                warnings.append("Sertifika başlangıç tarihi bulunamadı.")

            if valid_to is None:
                warnings.append("Sertifika bitiş tarihi bulunamadı.")

            return self._success(
                data={
                    "issuer": issuer,
                    "valid_from": valid_from,
                    "valid_to": valid_to,
                },
                warnings=tuple(warnings),
            )

        except (OSError, ssl.SSLError, ValueError) as exc:
            return self._failure(
                f"TLS sertifikası alınamadı: {type(exc).__name__}: {exc}"
            )

    @staticmethod
    def _extract_issuer(issuer: Any) -> str | None:
        """Sertifika veren kurumun adını çıkarır."""
        if not isinstance(issuer, tuple):
            return None

        for group in issuer:
            if not isinstance(group, tuple):
                continue

            for attribute in group:
                if (
                    isinstance(attribute, tuple)
                    and len(attribute) == 2
                    and attribute[0] == "organizationName"
                    and isinstance(attribute[1], str)
                ):
                    return attribute[1]

        return None

    @staticmethod
    def _format_date(value: str | None) -> str | None:
        """Sertifika tarihini UTC ISO 8601 biçimine dönüştürür."""
        if not isinstance(value, str):
            return None

        try:
            from datetime import datetime

            parsed_date = datetime.strptime(
                value,
                "%b %d %H:%M:%S %Y %Z",
            )

            return (
                parsed_date.replace(tzinfo=timezone.utc)
                .isoformat()
                .replace("+00:00", "Z")
            )

        except ValueError:
            return None
