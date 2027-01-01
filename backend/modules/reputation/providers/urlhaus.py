"""URLhaus (abuse.ch): zararlı yazılım dağıtan URL'ler.
Ücretsiz Auth-Key: https://auth.abuse.ch/
"""
from __future__ import annotations

from ..targets import Target, same_url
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

        result.reference = data.get("urlhaus_reference")
        result.malware_indicators = dedupe(u.get("url") for u in urls)
        result.verdict = "unknown"
        for row in urls:
            value = (row.get("url") or "").strip()
            if value not in result.malware_indicators:
                continue
            status = row.get("url_status")
            if status not in ("online", "offline"):
                status = "unknown"
            seen = row.get("last_online")
            metadata = status, seen if isinstance(seen, str) else None
            if result.url_metadata.setdefault(value, metadata) != metadata:
                # Conflicting duplicate rows cannot prove current activity.
                result.url_metadata[value] = ("unknown", None)

        if target.type == "url" and any(
            state == "online" and same_url(target.original, value)
            for value, (state, _) in result.url_metadata.items()
        ):
            result.verdict = "malicious"
            result.threat_type = data.get("threat") or "malware_download"
            result.blacklist_matches = ["urlhaus"] + [
                name for name, state in (data.get("blacklists") or {}).items()
                if state and state != "not listed"
            ]
        return result
