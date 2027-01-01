"""OpenPhish community feed: güncel phishing URL listesi (anahtar gerekmez).

Feed bir kez indirilir, hedef URL'si ya da host'u listede var mı diye bakılır.
Feed birkaç saatte bir güncellendiği için 1 saat önbellekte tutulur.
"""
from __future__ import annotations

import threading
import time
from typing import Optional
from urllib.parse import urlsplit

from ..targets import Target, url_key
from .base import BaseProvider, ProviderResult, dedupe

FEED_URL = "https://openphish.com/feed.txt"
CACHE_SECONDS = 3600


def _host(url: str) -> Optional[str]:
    try:
        h = urlsplit(url).hostname
    except ValueError:
        return None
    return h.rstrip(".").lower() if h else None


class OpenPhishProvider(BaseProvider):
    name = "openphish"
    requires_key = False

    def __init__(self, **kw):
        super().__init__("", **kw)
        self._feed: list[str] = []
        self._loaded_at = 0.0
        self._feed_lock = threading.Lock()

    def _load_feed(self) -> list[str]:
        with self._feed_lock:
            if not self._feed or time.monotonic() - self._loaded_at > CACHE_SECONDS:
                text = self._request("GET", FEED_URL).text
                self._feed = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
                self._loaded_at = time.monotonic()
            return self._feed

    def lookup(self, target: Target) -> ProviderResult:
        feed = self._load_feed()
        if target.type == "url":
            wanted = url_key(target.original)
            matches = [u for u in feed if wanted and url_key(u) == wanted]
        else:
            matches = [u for u in feed if _host(u) == target.host]

        result = ProviderResult(provider=self.name, reference=FEED_URL)
        if matches:
            result.verdict = "malicious" if target.type == "url" else "unknown"
            result.threat_type = "phishing"
            if target.type == "url":
                result.blacklist_matches = ["openphish"]
            result.phishing_indicators = dedupe(matches)
        else:
            result.verdict = "unknown"
        return result
