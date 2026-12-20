
"""Certificate Transparency üzerinden sertifika geçmişini toplar."""

from typing import Any

import requests

from modules.domain.providers.base import BaseDomainProvider, ProviderResult


CT_SEARCH_URL = "https://crt.sh/"
USER_AGENT = "Internet-Trust-Intelligence-Platform/1.0"


class CertificateTransparencyProvider(BaseDomainProvider):
    """crt.sh üzerinden domain sertifika kayıtlarını toplar."""

    source_name = "certificate_transparency"

    def __init__(
        self,
        timeout: int | float = 10,
        session: requests.Session | None = None,
    ) -> None:
        """CT sağlayıcısını HTTP oturumuyla başlatır."""
        super().__init__(timeout)

        self.session = (
            session if session is not None else requests.Session()
        )
        self.session.headers.update(
            {
                "User-Agent": USER_AGENT,
                "Accept": "application/json",
            }
        )

    def _collect(self, domain: str) -> ProviderResult:
        """Domain için herkese açık sertifika kayıtlarını toplar."""
        try:
            response = self.session.get(
                CT_SEARCH_URL,
                params={
                    "q": f"%.{domain}",
                    "output": "json",
                },
                timeout=self.timeout,
            )
            response.raise_for_status()

            records = response.json()

            if not isinstance(records, list):
                return self._failure(
                    "CT yanıtı geçerli bir liste değil."
                )

            certificates = []
            warnings = []
            seen_ids = set()

            for record in records:
                if not isinstance(record, dict):
                    warnings.append(
                        "Geçersiz sertifika kaydı atlandı."
                    )
                    continue

                certificate = self._parse_certificate(record)

                if certificate is None:
                    warnings.append(
                        "Eksik veya geçersiz sertifika kaydı atlandı."
                    )
                    continue

                certificate_id = certificate["id"]

                if certificate_id in seen_ids:
                    continue

                seen_ids.add(certificate_id)
                certificates.append(certificate)

            if not certificates:
                return self._failure(
                    "Domain için geçerli sertifika kaydı bulunamadı."
                )

            return self._success(
                data={"certificates": certificates},
                warnings=tuple(warnings),
            )

        except requests.RequestException as exc:
            return self._failure(
                f"CT isteği başarısız: {type(exc).__name__}: {exc}"
            )

        except ValueError as exc:
            return self._failure(
                f"CT yanıtı okunamadı: {exc}"
            )

    @staticmethod
    def _parse_certificate(
        record: dict[str, Any],
    ) -> dict[str, Any] | None:
        """CT kayıtlarını standart veri yapısına dönüştürür."""
        certificate_id = record.get("id")

        if (
            isinstance(certificate_id, bool)
            or not isinstance(certificate_id, (str, int))
            or not str(certificate_id).strip()
        ):
            return None

        common_name = record.get("common_name")
        name_value = record.get("name_value")
        issuer = record.get("issuer_name")

        if common_name is not None and not isinstance(common_name, str):
            return None

        if name_value is not None and not isinstance(name_value, str):
            return None

        if issuer is not None and not isinstance(issuer, str):
            return None

        return {
            "id": str(certificate_id),
            "common_name": common_name,
            "name_value": name_value,
            "issuer": issuer,
            "not_before": record.get("not_before"),
            "not_after": record.get("not_after"),
        }
