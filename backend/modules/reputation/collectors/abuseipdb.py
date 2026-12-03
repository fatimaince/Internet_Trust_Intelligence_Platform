"""AbuseIPDB - kötüye kullanım raporlanan IP adresleri.

Ücretsiz API anahtarı: https://www.abuseipdb.com/account/api
Ücretsiz planda günlük istek limiti düşüktür; blacklist uç noktasını günde
bir kez çağırmak yeterli. Tek tek IP sorgusu için check_ips() kullanın.
"""
from __future__ import annotations

from .base import BaseCollector, CollectorError, RawRecord


class AbuseIPDBCollector(BaseCollector):
    name = "abuseipdb"
    BASE = "https://api.abuseipdb.com/api/v2"

    def __init__(self, api_key: str, confidence_minimum: int = 90, limit: int = 10000, **kwargs):
        super().__init__(**kwargs)
        if not api_key:
            raise CollectorError("ABUSEIPDB_API_KEY tanımlı değil")
        self.session.headers.update({"Key": api_key, "Accept": "application/json"})
        self.confidence_minimum = confidence_minimum
        self.limit = limit

    def fetch(self) -> list[RawRecord]:
        """Yüksek güvenle kötü olarak raporlanmış IP'lerin listesi."""
        resp = self._get(
            f"{self.BASE}/blacklist",
            params={"confidenceMinimum": self.confidence_minimum, "limit": self.limit},
        )
        data = resp.json()
        if "errors" in data:
            raise CollectorError(f"abuseipdb: {data['errors']}")

        return [
            RawRecord(
                indicator=item["ipAddress"],
                indicator_type="ip",
                payload={
                    "endpoint": "blacklist",
                    "abuse_confidence_score": item.get("abuseConfidenceScore"),
                    "last_reported_at": item.get("lastReportedAt"),
                    "country_code": item.get("countryCode"),
                },
            )
            for item in data.get("data", [])
            if item.get("ipAddress")
        ]

    def check_ips(self, ips: list[str], max_age_days: int = 90) -> list[RawRecord]:
        """Belirli IP'leri tek tek sorgular (ör. Sümeyye'nin modülünden gelen IP'ler)."""
        records = []
        for ip in ips:
            resp = self._get(
                f"{self.BASE}/check",
                params={"ipAddress": ip, "maxAgeInDays": max_age_days},
            )
            d = resp.json().get("data", {})
            records.append(RawRecord(
                indicator=ip,
                indicator_type="ip",
                payload={
                    "endpoint": "check",
                    "abuse_confidence_score": d.get("abuseConfidenceScore"),
                    "total_reports": d.get("totalReports"),
                    "num_distinct_users": d.get("numDistinctUsers"),
                    "last_reported_at": d.get("lastReportedAt"),
                    "is_whitelisted": d.get("isWhitelisted"),
                    "usage_type": d.get("usageType"),
                    "isp": d.get("isp"),
                    "domain": d.get("domain"),
                    "country_code": d.get("countryCode"),
                },
            ))
        return records
