"""VirusTotal API v3: 70+ güvenlik motorunun domain/IP/URL değerlendirmesi.
Ücretsiz anahtar: https://www.virustotal.com/gui/my-apikey

Ücretsiz (public) API'nin dakikalık ve günlük kotası düşüktür ve ticari
kullanıma izin verilmez. Bu yüzden istekler arasında bekleme var.
"""
from __future__ import annotations

import base64
from collections import Counter

from ..targets import Target
from .base import BaseProvider, ProviderResult

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"

MALWARE_WORDS = ("malware", "malicious")

# Kaç motor "malicious" derse hedef "malicious" sayılır. Gerçek veri testinde
# (2026-12-04) 8.8.8.8 gibi temiz bir hedefi bile 92 motordan 1'i işaretledi;
# gerçekten zararlı bir IP'yi (AbuseIPDB %100) ise 10 motor işaretledi.
# Bu yüzden tek motorun kararı yerine motorların ortak görüşü esas alınır.
MALICIOUS_MIN_ENGINES = 3

# Tek motorun işareti puanlanmaz; "zayıf uyarı" bilgisi olarak gösterilir.
SUSPICIOUS_MIN_ENGINES = 2


def url_id(url: str) -> str:
    """VT URL kimliği: base64url, '=' dolgusu olmadan."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


class VirusTotalProvider(BaseProvider):
    name = "virustotal"
    requires_key = True
    min_interval = 15.0              # ücretsiz kota: dakikada en fazla 4 istek

    def __init__(self, api_key: str = "", **kw):
        super().__init__(api_key, **kw)
        if api_key:
            self.session.headers["x-apikey"] = api_key

    def lookup(self, target: Target) -> ProviderResult:
        if target.type == "url":
            path, gui = f"urls/{url_id(target.url)}", f"{GUI}/url/{url_id(target.url)}"
        elif target.type == "ip":
            path, gui = f"ip_addresses/{target.host}", f"{GUI}/ip-address/{target.host}"
        else:
            path, gui = f"domains/{target.host}", f"{GUI}/domain/{target.host}"

        resp = self._request("GET", f"{API}/{path}", ok_404=True)
        result = ProviderResult(provider=self.name, reference=gui)
        if resp is None:                 # VT bu hedefi hiç görmemiş
            result.verdict = "unknown"
            return result

        attrs = (self._json(resp).get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        malicious, suspicious = stats.get("malicious", 0), stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)

        if malicious >= MALICIOUS_MIN_ENGINES:
            result.verdict = "malicious"
        elif malicious + suspicious >= SUSPICIOUS_MIN_ENGINES:
            result.verdict = "suspicious"
        elif harmless > 0:
            result.verdict = "harmless"
        else:
            result.verdict = "unknown"

        # Motorların zararlı/şüpheli dediği sonuçlardan en sık geçen tehdit türü
        flagged = [
            (r.get("result") or "").lower()
            for r in (attrs.get("last_analysis_results") or {}).values()
            if r.get("category") in ("malicious", "suspicious")
        ]
        kinds = Counter(
            "phishing" if "phish" in f else "malware" if any(w in f for w in MALWARE_WORDS) else f
            for f in flagged if f and f not in ("clean", "unrated")
        )
        if kinds:
            result.threat_type = kinds.most_common(1)[0][0]
        elif malicious or suspicious:
            result.threat_type = "unclassified"
        # Hedef, ancak motorların ortak kararı "malicious" ise gösterge listelerine
        # eklenir; 1-2 motorun işareti kanıt olarak gösterilmez.
        if result.verdict == "malicious":
            if kinds.get("phishing"):
                result.phishing_indicators = [target.original]
            if kinds.get("malware"):
                result.malware_indicators = [target.original]
        return result
