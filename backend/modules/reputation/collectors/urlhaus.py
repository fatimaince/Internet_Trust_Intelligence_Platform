"""URLhaus (abuse.ch) - zararlı yazılım dağıtan URL'ler.

Ücretsiz Auth-Key gerekir: https://auth.abuse.ch/
"""
from __future__ import annotations

from .base import BaseCollector, CollectorError, RawRecord


class URLhausCollector(BaseCollector):
    name = "urlhaus"
    RECENT_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{limit}/"

    def __init__(self, auth_key: str, limit: int = 1000, **kwargs):
        super().__init__(**kwargs)
        if not auth_key:
            raise CollectorError("URLHAUS_AUTH_KEY tanımlı değil")
        self.session.headers["Auth-Key"] = auth_key
        self.limit = limit

    def fetch(self) -> list[RawRecord]:
        resp = self._get(self.RECENT_URL.format(limit=self.limit))
        data = resp.json()
        status = data.get("query_status")
        if status == "no_results":
            return []
        if status != "ok":
            raise CollectorError(f"urlhaus: beklenmeyen query_status={status!r}")

        records = []
        for item in data.get("urls", []):
            url = item.get("url")
            if not url:
                continue
            records.append(RawRecord(
                indicator=url,
                indicator_type="url",
                payload={
                    "urlhaus_id": item.get("id"),
                    "host": item.get("host"),
                    "url_status": item.get("url_status"),   # online / offline
                    "threat": item.get("threat"),           # malware_download
                    "tags": item.get("tags") or [],
                    "date_added": item.get("date_added"),
                    "blacklists": item.get("blacklists") or {},
                    "reference": item.get("urlhaus_reference"),
                },
            ))
        return records
