"""AbuseIPDB: kötüye kullanım raporlanan IP adresleri (yalnızca IP hedefler).
Ücretsiz anahtar: https://www.abuseipdb.com/account/api
"""
from __future__ import annotations

from ..targets import Target
from .base import BaseProvider, NotApplicable, ProviderError, ProviderResult

API = "https://api.abuseipdb.com/api/v2"
GUI = "https://www.abuseipdb.com/check"

MALICIOUS_SCORE = 50    # abuseConfidenceScore (0-100) bu ve üstü: malicious
SUSPICIOUS_SCORE = 25   # bu ve üstü: suspicious; altı puanlanmaz, bilgi olarak gösterilir


class AbuseIPDBProvider(BaseProvider):
    name = "abuseipdb"
    requires_key = True

    def __init__(self, api_key: str = "", max_age_days: int = 90, **kw):
        super().__init__(api_key, **kw)
        if api_key:
            self.session.headers.update({"Key": api_key, "Accept": "application/json"})
        self.max_age_days = max_age_days

    def supports(self, target: Target) -> bool:
        """AbuseIPDB yalnızca IP adreslerini destekler."""
        return target.type == "ip"
    def lookup(self, target: Target) -> ProviderResult:
        if not self.supports(target):
            raise NotApplicable("AbuseIPDB yalnızca IP adreslerini sorgular")

        data = self._json(self._request(
            "GET", f"{API}/check",
            params={"ipAddress": target.host, "maxAgeInDays": self.max_age_days},
        ))
        if "errors" in data:
            raise ProviderError(str(data["errors"]))
        d = data.get("data") or {}

        result = ProviderResult(provider=self.name, reference=f"{GUI}/{target.host}")
        score = d.get("abuseConfidenceScore")
        if d.get("isWhitelisted"):
            result.verdict = "harmless"
        elif score is None or (score == 0 and not d.get("totalReports")):
            result.verdict = "unknown"
        elif score >= MALICIOUS_SCORE:
            result.verdict = "malicious"
            result.threat_type = "abuse"
            result.blacklist_matches = ["abuseipdb"]
        elif score > 0:
            # Düşük puan zararlı da temiz de sayılmaz.
            result.verdict = "suspicious" if score >= SUSPICIOUS_SCORE else "unknown"
            result.threat_type = "abuse"
        else:
            result.verdict = "harmless"
        return result
