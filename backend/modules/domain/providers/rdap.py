
"""RDAP üzerinden domain kayıt bilgilerini toplayan sağlayıcı."""

import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlsplit

import requests

from modules.domain.providers.base import BaseDomainProvider, ProviderResult
from modules.domain.targets import get_registered_domain


IANA_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_CACHE_TTL = 24 * 60 * 60
USER_AGENT = "Internet-Trust-Intelligence-Platform/1.0"


class RDAPProvider(BaseDomainProvider):
    """IANA Bootstrap üzerinden domain kayıt bilgilerini toplar."""

    source_name = "rdap"

    def __init__(
        self,
        timeout: int | float = 10,
        session: requests.Session | None = None,
    ) -> None:
        """RDAP sağlayıcısını HTTP oturumuyla başlatır."""
        super().__init__(timeout)

        self.session = (
            session if session is not None else requests.Session()
        )
        self.session.headers.update(
            {
                "User-Agent": USER_AGENT,
                "Accept": "application/rdap+json, application/json",
            }
        )

        self._bootstrap_data: dict[str, Any] | None = None
        self._bootstrap_fetched_at: float | None = None

    def _collect(self, domain: str) -> ProviderResult:
        """Domain için RDAP kayıt bilgilerini toplar."""
        query_domain = get_registered_domain(domain)

        if query_domain is None:
            return self._failure(
                "Domain için kayıtlı ana domain belirlenemedi."
            )

        bootstrap_data = self._get_bootstrap_data()
        rdap_server = self._find_rdap_server(query_domain, bootstrap_data)

        if rdap_server is None:
            return self._failure(
                f"{query_domain} için RDAP sunucusu bulunamadı."
            )

        rdap_url = (
            f"{rdap_server.rstrip('/')}/domain/"
            f"{quote(query_domain, safe='.-')}"
        )

        response = self._request(rdap_url)
        rdap_data = response.json()

        if not isinstance(rdap_data, dict):
            return self._failure(
                "RDAP yanıtı geçerli bir JSON nesnesi değil."
            )

        response_domain = rdap_data.get("ldhName")

        if (
            isinstance(response_domain, str)
            and response_domain.rstrip(".").casefold()
            != query_domain.casefold()
        ):
            return self._failure(
                "RDAP yanıtındaki domain adı sorgulanan domain ile eşleşmiyor."
            )

        warnings: list[str] = []
        registration_date = None
        expiration_date = None

        events = rdap_data.get("events", [])

        if not isinstance(events, list):
            warnings.append("RDAP events alanı geçerli değil.")
            events = []

        for event in events:
            if not isinstance(event, dict):
                continue

            action = event.get("eventAction")
            event_date = event.get("eventDate")

            if not isinstance(action, str) or not isinstance(event_date, str):
                continue

            if action.casefold() == "registration":
                registration_date = event_date
            elif action.casefold() in {"expiration", "expiry"}:
                expiration_date = event_date

        registration_date = self._parse_date(
            registration_date,
            "Kayıt tarihi",
            warnings,
        )
        expiration_date = self._parse_date(
            expiration_date,
            "Bitiş tarihi",
            warnings,
        )

        registrar = self._extract_registrar(
            rdap_data.get("entities", [])
        )

        if registration_date is None:
            warnings.append("Kayıt tarihi bulunamadı veya okunamadı.")

        if expiration_date is None:
            warnings.append("Bitiş tarihi bulunamadı veya okunamadı.")

        if registrar is None:
            warnings.append("Registrar bilgisi bulunamadı.")

        return self._success(
            data={
                "registration_date": registration_date,
                "expiration_date": expiration_date,
                "registrar": registrar,
                "domain_age_days": self._calculate_domain_age(
                    registration_date
                ),
            },
            warnings=tuple(warnings),
        )

    def _get_bootstrap_data(self) -> dict[str, Any]:
        """IANA Bootstrap verisini 24 saat boyunca önbellekte tutar."""
        now = time.monotonic()

        if (
            self._bootstrap_data is not None
            and self._bootstrap_fetched_at is not None
            and now - self._bootstrap_fetched_at < BOOTSTRAP_CACHE_TTL
        ):
            return self._bootstrap_data

        response = self._request(IANA_RDAP_BOOTSTRAP_URL)
        data = response.json()

        if (
            not isinstance(data, dict)
            or not isinstance(data.get("services"), list)
        ):
            raise ValueError("IANA Bootstrap yanıtı geçersiz.")

        self._bootstrap_data = data
        self._bootstrap_fetched_at = now

        return data

    def _request(self, url: str) -> requests.Response:
        """HTTPS isteği gönderir ve HTTP hatalarını kontrol eder."""
        response = self.session.get(
            url,
            timeout=self.timeout,
            allow_redirects=True,
        )

        parsed_url = urlsplit(response.url)

        if parsed_url.scheme != "https" or not parsed_url.hostname:
            raise ValueError(
                "İstek güvenli olmayan bir adrese yönlendirildi."
            )

        if response.status_code == 404:
            raise RuntimeError("RDAP kaydı bulunamadı (404).")

        if response.status_code == 429:
            raise RuntimeError("RDAP istek sınırına ulaşıldı (429).")

        if 500 <= response.status_code <= 599:
            raise RuntimeError(
                f"RDAP sunucusunda hata oluştu ({response.status_code})."
            )

        response.raise_for_status()
        return response

    @staticmethod
    def _find_rdap_server(
        domain: str,
        bootstrap_data: dict[str, Any],
    ) -> str | None:
        """Domain uzantısına ait HTTPS RDAP sunucusunu bulur."""
        tld = domain.rsplit(".", 1)[-1].casefold()

        for service in bootstrap_data["services"]:
            if not isinstance(service, list) or len(service) != 2:
                continue

            tlds, urls = service

            if not isinstance(tlds, list):
                continue

            normalized_tlds = {
                item.casefold()
                for item in tlds
                if isinstance(item, str)
            }

            if tld not in normalized_tlds:
                continue

            if not isinstance(urls, list):
                continue

            for url in urls:
                if not isinstance(url, str):
                    continue

                parsed_url = urlsplit(url)

                if (
                    parsed_url.scheme == "https"
                    and parsed_url.hostname
                    and not parsed_url.username
                    and not parsed_url.password
                ):
                    return url

        return None


    @staticmethod
    def _parse_date(
        value: str | None,
        label: str,
        warnings: list[str],
    ) -> str | None:
        """Tarihi UTC ISO 8601 biçimine dönüştürür."""
        if value is None:
            return None

        try:
            parsed_date = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )

            if parsed_date.tzinfo is None:
                warnings.append(
                    f"{label} saat dilimi içermiyor; UTC kabul edildi."
                )
                parsed_date = parsed_date.replace(
                    tzinfo=timezone.utc
                )

            return (
                parsed_date.astimezone(timezone.utc)
                .isoformat()
                .replace("+00:00", "Z")
            )

        except (ValueError, TypeError):
            warnings.append(f"{label} geçerli bir tarih değil.")
            return None

    @staticmethod
    def _extract_registrar(entities: Any) -> str | None:
        """RDAP entity kayıtlarından registrar adını çıkarır."""
        if not isinstance(entities, list):
            return None

        for entity in entities:
            if not isinstance(entity, dict):
                continue

            roles = entity.get("roles")

            if not isinstance(roles, list) or "registrar" not in roles:
                continue

            vcard = entity.get("vcardArray")

            if not isinstance(vcard, list) or len(vcard) != 2:
                continue

            if not isinstance(vcard[1], list):
                continue

            for item in vcard[1]:
                if (
                    isinstance(item, list)
                    and len(item) >= 4
                    and item[0] == "fn"
                    and isinstance(item[3], str)
                    and item[3].strip()
                ):
                    return item[3].strip()

        return None

    @staticmethod
    def _calculate_domain_age(
        registration_date: str | None,
    ) -> int | None:
        """Kayıt tarihinden itibaren geçen gün sayısını hesaplar."""
        if registration_date is None:
            return None

        parsed_date = datetime.fromisoformat(
            registration_date.replace("Z", "+00:00")
        )

        return max(
            0,
            (
                datetime.now(timezone.utc) - parsed_date
            ).days,
        )
