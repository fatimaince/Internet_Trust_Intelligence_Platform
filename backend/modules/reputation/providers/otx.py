"""AlienVault OTX: topluluk tehdit raporları (pulse) ve göstergeleri.
Ücretsiz anahtar: https://otx.alienvault.com/ → Settings → OTX Key
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import quote

from ..targets import Target
from .base import BaseProvider, ProviderResult, dedupe

API = "https://otx.alienvault.com/api/v1/indicators"
GUI = "https://otx.alienvault.com/indicator"

_WHITELISTED_DOMAIN = re.compile(r"whitelisted domain\s+(\S+)", re.IGNORECASE)


def whitelist_covers_target(target: Target, validation: list) -> bool:
    """OTX beyaz listesi hedefin KENDİSİNİ mi kapsıyor?

    Gerçek veri testinde (2026-12-04) square.site üzerindeki bir phishing
    sayfası için OTX "Whitelisted domain square.site" döndürdü. Beyaz listede
    olan platformun kendisi; üzerindeki herhangi bir alt alan adı ya da sayfa
    değil. Bu yüzden:
      - IP: yalnızca mesaj hedef IP'nin kendisini adlandırıyorsa kapsar.
        "contained in whitelisted prefix" paylaşılan bir IP bloğunu anlatır.
      - domain: yalnızca beyaz listedeki domain hedefle birebir aynıysa kapsar
      - URL: hiçbir zaman (güvenilir bir domainde de zararlı sayfa olabilir)
    """
    if not validation:
        return False
    if target.type == "ip":
        for item in validation:
            if not isinstance(item, dict):
                continue
            match = re.fullmatch(r"whitelisted ip(?: address)?\s+(\S+)",
                                 str(item.get("message", "")), re.IGNORECASE)
            if match:
                try:
                    if str(ipaddress.ip_address(match[1])) == target.host:
                        return True
                except ValueError:
                    continue
        return False
    if target.type == "url":
        return False
    for item in validation:
        message = (item.get("message") or "") if isinstance(item, dict) else str(item)
        match = _WHITELISTED_DOMAIN.fullmatch(message.strip())
        if match and match.group(1).rstrip(".").lower() == target.host:
            return True
    return False


class OTXProvider(BaseProvider):
    name = "alienvault_otx"
    requires_key = True

    def __init__(self, api_key: str = "", **kw):
        super().__init__(api_key, **kw)
        if api_key:
            self.session.headers["X-OTX-API-KEY"] = api_key

    def lookup(self, target: Target) -> ProviderResult:
        if target.type == "url":
            kind, value, gui_kind = "url", target.url, "url"
        elif target.type == "ip":
            kind = "IPv6" if ipaddress.ip_address(target.host).version == 6 else "IPv4"
            value, gui_kind = target.host, "ip"
        else:
            kind, value, gui_kind = "domain", target.host, "domain"

        resp = self._request("GET", f"{API}/{kind}/{quote(value, safe='')}/general", ok_404=True)
        result = ProviderResult(provider=self.name, reference=f"{GUI}/{gui_kind}/{quote(value, safe='')}")
        if resp is None:
            result.verdict = "unknown"
            return result

        data = self._json(resp)
        pulses = (data.get("pulse_info") or {}).get("pulses") or []
        whitelisted = whitelist_covers_target(target, data.get("validation") or [])

        if pulses:
            result.verdict = "unknown"  # Kampanya ilişkisi doğrudan karar değildir.
        elif whitelisted:
            result.verdict = "harmless"
        else:
            result.verdict = "unknown"

        tags = [t.lower() for p in pulses for t in (p.get("tags") or [])]
        families = [
            (f.get("display_name") if isinstance(f, dict) else f)
            for p in pulses for f in (p.get("malware_families") or [])
        ]
        if any("phish" in t for t in tags):
            result.threat_type = "phishing"
            result.phishing_indicators = dedupe(p.get("name") for p in pulses
                                                if any("phish" in t.lower() for t in (p.get("tags") or [])))
        elif families or any("malware" in t for t in tags):
            result.threat_type = "malware"
        result.malware_indicators = dedupe(families)
        return result
