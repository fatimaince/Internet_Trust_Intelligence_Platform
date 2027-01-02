"""VirusTotal API v3: 70+ güvenlik motorunun domain/IP/URL değerlendirmesi.
Ücretsiz anahtar: https://www.virustotal.com/gui/my-apikey

Ücretsiz (public) API'nin dakikalık ve günlük kotası düşüktür ve ticari
kullanıma izin verilmez. Bu yüzden istekler arasında bekleme var.
"""
from __future__ import annotations

import base64
import time
from collections import Counter
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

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

# Bundan eski "temiz" tarama güncel sayılmaz. Eski tehdit kararı geçerli kalır.
MAX_CLEAN_AGE_DAYS = 180

# threat_type değerleri: kararın neye dayandığını kurallara bildirir.
SITE_VERDICT = "site_verdict"
OUTDATED_SCAN = "outdated_scan"


def url_id(url: str) -> str:
    """VT URL kimliği: base64url, '=' dolgusu olmadan."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def standard_url(target: Target) -> str:
    """VT adresi standart biçimiyle saklar: küçük harfli host, "/" yolu, varsayılan port yok."""
    parts = urlsplit(target.url or "")
    host = f"[{target.host}]" if ":" in target.host else target.host
    if parts.port and parts.port != {"http": 80, "https": 443}.get(parts.scheme):
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path or "/", parts.query, ""))


def _verdict(stats: dict) -> str:
    malicious, suspicious = stats.get("malicious", 0), stats.get("suspicious", 0)
    if malicious >= MALICIOUS_MIN_ENGINES:
        return "malicious"
    if malicious + suspicious >= SUSPICIOUS_MIN_ENGINES:
        return "suspicious"
    return "harmless" if stats.get("harmless", 0) > 0 else "unknown"


def _is_outdated(date: object) -> bool:
    """Tarih yoksa veya okunamıyorsa eski olduğu iddia edilmez."""
    if isinstance(date, bool) or not isinstance(date, (int, float)) or date <= 0:
        return False
    return time.time() - date > MAX_CLEAN_AGE_DAYS * 86400


class VirusTotalProvider(BaseProvider):
    name = "virustotal"
    requires_key = True
    min_interval = 15.0              # ücretsiz kota: dakikada en fazla 4 istek

    def __init__(self, api_key: str = "", **kw):
        super().__init__(api_key, **kw)
        if api_key:
            self.session.headers["x-apikey"] = api_key

    def _attributes(self, path: str) -> Optional[dict]:
        """VT kaydı; VT hedefi hiç görmemişse None."""
        resp = self._request("GET", f"{API}/{path}", ok_404=True)
        if resp is None:
            return None
        return (self._json(resp).get("data") or {}).get("attributes") or {}

    def lookup(self, target: Target) -> ProviderResult:
        if target.host_is_ip:
            site, site_gui = f"ip_addresses/{target.host}", f"{GUI}/ip-address/{target.host}"
        else:
            site, site_gui = f"domains/{target.host}", f"{GUI}/domain/{target.host}"
        if target.type != "url":
            return self._read(target, self._attributes(site), site_gui)

        page_id = url_id(standard_url(target))
        result = self._read(target, self._attributes(f"urls/{page_id}"), f"{GUI}/url/{page_id}")
        if result.verdict == "unknown":
            # Sayfa tanınmıyorsa sitesine bak. Aynı sitede temiz sayfalar da olabileceği
            # için sayfa en fazla "suspicious" olur; temiz site sayfayı temiz göstermez.
            stats = (self._attributes(site) or {}).get("last_analysis_stats") or {}
            if _verdict(stats) in ("malicious", "suspicious"):
                return ProviderResult(provider=self.name, verdict="suspicious",
                                      threat_type=SITE_VERDICT, reference=site_gui)
        return result

    def _read(self, target: Target, attrs: Optional[dict], gui: str) -> ProviderResult:
        result = ProviderResult(provider=self.name, reference=gui)
        if attrs is None:
            result.verdict = "unknown"
            return result

        stats = attrs.get("last_analysis_stats") or {}
        malicious, suspicious = stats.get("malicious", 0), stats.get("suspicious", 0)
        result.verdict = _verdict(stats)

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
        if result.verdict == "harmless" and _is_outdated(attrs.get("last_analysis_date")):
            result.verdict = "unknown"
            result.threat_type = result.threat_type or OUTDATED_SCAN
        # Hedef, ancak motorların ortak kararı "malicious" ise gösterge listelerine
        # eklenir; 1-2 motorun işareti kanıt olarak gösterilmez.
        if result.verdict == "malicious":
            if kinds.get("phishing"):
                result.phishing_indicators = [target.original]
            if kinds.get("malware"):
                result.malware_indicators = [target.original]
        return result
