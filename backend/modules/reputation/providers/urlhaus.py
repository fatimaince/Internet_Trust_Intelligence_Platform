"""URLhaus (abuse.ch): zararlı yazılım dağıtan URL'ler.
Ücretsiz Auth-Key: https://auth.abuse.ch/
"""
from __future__ import annotations

from ..targets import Target
from .base import BaseProvider, ProviderError, ProviderResult, dedupe

API = "https://urlhaus-api.abuse.ch/v1"


class URLhausProvider(BaseProvider):
    name = "urlhaus"
    requires_key = True

    def __init__(self, api_key: str = "", **kw):
        super().__init__(api_key, **kw)
        if api_key:
            self.session.headers["Auth-Key"] = api_key

    def lookup(self, target: Target) -> ProviderResult:
        if target.type == "url":
            data = self._json(self._request("POST", f"{API}/url/", data={"url": target.url}))
            urls = [data] if data.get("query_status") == "ok" else []
        else:
            data = self._json(self._request("POST", f"{API}/host/", data={"host": target.host}))
            urls = data.get("urls") or []

        status = data.get("query_status")
        if status not in ("ok", "no_results"):
            raise ProviderError(f"beklenmeyen query_status={status!r}")

        result = ProviderResult(provider=self.name)
        if status == "no_results":
            result.verdict = "unknown"          # listede yok: temiz olduğu anlamına gelmez
            return result

        online = [u for u in urls if u.get("url_status") == "online"]
        result.verdict = "malicious" if (online or target.type == "url") else "suspicious"
        threats = [u.get("threat") for u in urls if u.get("threat")]
        result.threat_type = threats[0] if threats else "malware_download"
        result.reference = data.get("urlhaus_reference")
        result.blacklist_matches = ["urlhaus"] + [
            name for name, state in (data.get("blacklists") or {}).items()
            if state and state != "not listed"
        ]
        result.malware_indicators = dedupe(u.get("url") for u in urls)
        return result
