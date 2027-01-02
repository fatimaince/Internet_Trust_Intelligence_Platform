"""Tehdit istihbaratı kaynaklarının (provider) ortak altyapısı."""
from __future__ import annotations

import logging
import threading
import time
from abc import ABC, abstractmethod
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Optional

import requests

from ..targets import Target

log = logging.getLogger(__name__)

USER_AGENT = "InternetTrustIntelligence/0.2 (student project)"

# urllib3 can include the full request path (including encoded targets) in
# debug and retry records. Filter at the emitting logger, before any handler.
_private_http = ContextVar("reputation_private_http", default=False)

# Toplama süresinin bittiği an (time.monotonic). None: sınır yok.
lookup_deadline: ContextVar[Optional[float]] = ContextVar("reputation_lookup_deadline", default=None)
TIMED_OUT = "zamanında yanıt vermedi"


def _allow_transport_record(record: logging.LogRecord) -> bool:
    return not _private_http.get()


for _name in ("urllib3", "urllib3.connectionpool", "urllib3.connection",
              "urllib3.poolmanager", "urllib3.util.retry", "urllib3.response"):
    logging.getLogger(_name).addFilter(_allow_transport_record)


class ProviderError(Exception):
    """Kaynaktan veri alınamadı (ağ hatası, yetki, kota...)."""


class NotApplicable(Exception):
    """Bu kaynak bu hedef türünü desteklemiyor (örn. AbuseIPDB yalnızca IP)."""


@dataclass
class ProviderResult:
    """Bir kaynağın tek hedef için katkısı; raw_data şablonuna birebir karşılık gelir."""
    provider: str
    verdict: Optional[str] = None            # malicious | suspicious | harmless | unknown
    threat_type: Optional[str] = None
    reference: Optional[str] = None
    blacklist_matches: list[str] = field(default_factory=list)
    phishing_indicators: list[str] = field(default_factory=list)
    malware_indicators: list[str] = field(default_factory=list)

    # Internal metadata, never serialized into the shared envelope.
    url_metadata: dict[str, tuple[str, str | None]] = field(default_factory=dict)

    def indicator(self) -> dict:
        return {
            "provider": self.provider,
            "verdict": self.verdict,
            "threat_type": self.threat_type,
            "reference": self.reference,
        }


class BaseProvider(ABC):
    name: str = "base"
    timeout: int = 20
    max_retries: int = 3
    min_interval: float = 0.0        # iki istek arası minimum saniye (kota için)
    requires_key: bool = False

    def __init__(self, api_key: str = "", session: Optional[requests.Session] = None,
                 sleep=time.sleep):
        self.api_key = api_key
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", USER_AGENT)
        self._sleep = sleep
        self._last_call: Optional[float] = None    # henüz istek atılmadı
        self._throttle_lock = threading.Lock()

    @property
    def configured(self) -> bool:
        return bool(self.api_key) or not self.requires_key

    def supports(self, target: Target) -> bool:
        """Kaynağın belirtilen hedef türünü destekleyip desteklemediğini döndürür."""
        return True

    

    def _throttle(self) -> None:
        """İki istek arasında en az min_interval saniye bekler. İlk istekte beklemez.
        Eşzamanlı analizler sırayla birer zaman aralığı ayırır, kilitliyken beklenmez."""
        deadline = lookup_deadline.get()
        with self._throttle_lock:
            now = time.monotonic()
            slot = now
            if self.min_interval and self._last_call is not None:
                slot = max(now, self._last_call + self.min_interval)
            if deadline is not None and slot >= deadline:
                # Kullanılmayacak sırayı ayırma; sonraki analiz boşuna beklemesin.
                raise ProviderError(TIMED_OUT)
            self._last_call = slot
        if slot > now:
            self._sleep(slot - now)

    def _request(self, method: str, url: str, *, ok_404: bool = False, **kwargs) -> Optional[requests.Response]:
        """Geçici hatalarda (429, 5xx, bağlantı) artan beklemeyle tekrar dener.
        401/403'te hemen durur. ok_404=True ise 404 için None döner ("kayıt yok")."""
        last: Optional[str] = None
        deadline = lookup_deadline.get()
        for attempt in range(1, self.max_retries + 1):
            self._throttle()
            timeout = self.timeout
            if deadline is not None:
                timeout = min(timeout, max(0.1, deadline - time.monotonic()))
            try:
                token = _private_http.set(True)
                try:
                    resp = self.session.request(method, url, timeout=timeout, **kwargs)
                finally:
                    _private_http.reset(token)
            except requests.RequestException as exc:
                last = f"bağlantı hatası: {exc.__class__.__name__}"
            else:
                if resp.status_code in (401, 403):
                    raise ProviderError(f"yetkisiz (HTTP {resp.status_code}) - API anahtarını kontrol edin")
                if resp.status_code == 404 and ok_404:
                    return None
                if resp.status_code == 429 or resp.status_code >= 500:
                    last = f"HTTP {resp.status_code}"
                elif resp.status_code >= 400:
                    raise ProviderError(f"HTTP {resp.status_code}")
                else:
                    return resp
            if attempt < self.max_retries:
                wait = 2 ** attempt
                if deadline is not None and time.monotonic() + wait >= deadline:
                    raise ProviderError(TIMED_OUT)
                log.warning("%s: deneme %d başarısız (%s), %ds sonra tekrar", self.name, attempt, last, wait)
                self._sleep(wait)
        raise ProviderError(f"{self.max_retries} denemede başarısız ({last})")

    def _json(self, resp: requests.Response) -> dict:
        try:
            return resp.json()
        except ValueError as exc:
            raise ProviderError("geçersiz JSON yanıtı") from exc

    @abstractmethod
    def lookup(self, target: Target) -> ProviderResult:
        """Hedefi sorgular. Desteklenmeyen hedefte NotApplicable, hatada ProviderError."""


def dedupe(items, limit: int = 50) -> list[str]:
    seen, out = set(), []
    for x in items:
        if x and x not in seen:
            seen.add(x)
            out.append(x)
            if len(out) >= limit:
                break
    return out
