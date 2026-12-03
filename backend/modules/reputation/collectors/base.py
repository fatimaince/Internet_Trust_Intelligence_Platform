"""Tüm reputation collector'larının ortak altyapısı."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import requests

log = logging.getLogger(__name__)


@dataclass
class RawRecord:
    """Kaynaktan gelen tek bir kayıt (henüz temizlenmemiş)."""
    indicator: str
    indicator_type: str          # 'domain' | 'ip' | 'url'
    payload: dict = field(default_factory=dict)

    @property
    def payload_hash(self) -> str:
        data = json.dumps(self.payload, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(data.encode("utf-8")).hexdigest()


def detect_indicator_type(value: str) -> str:
    """Değerin IP, URL ya da domain olduğunu belirler."""
    value = value.strip()
    if "://" in value:
        return "url"
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        return "domain"


def host_of(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


class CollectorError(Exception):
    pass


class BaseCollector(ABC):
    name: str = "base"
    timeout: int = 30
    max_retries: int = 3

    def __init__(self, session: requests.Session | None = None):
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", "InternetTrustIntelligence/0.1 (student project)")

    def _get(self, url: str, **kwargs) -> requests.Response:
        """Geçici hatalarda (429, 5xx, bağlantı) artan beklemeyle tekrar dener."""
        last_exc: Exception | None = None
        for attempt in range(1, self.max_retries + 1):
            try:
                resp = self.session.get(url, timeout=self.timeout, **kwargs)
                if resp.status_code == 429 or resp.status_code >= 500:
                    raise CollectorError(f"{self.name}: HTTP {resp.status_code}")
                if resp.status_code in (401, 403):
                    # Yanlış/eksik anahtar: tekrar denemenin anlamı yok
                    raise CollectorError(f"{self.name}: yetkisiz (HTTP {resp.status_code}) - API anahtarını kontrol edin")
                resp.raise_for_status()
                return resp
            except CollectorError as exc:
                if "yetkisiz" in str(exc):
                    raise
                last_exc = exc
            except requests.RequestException as exc:
                last_exc = exc
            wait = 2 ** attempt
            log.warning("%s: deneme %d başarısız (%s), %ds sonra tekrar", self.name, attempt, last_exc, wait)
            time.sleep(wait)
        raise CollectorError(f"{self.name}: {self.max_retries} denemede başarısız: {last_exc}")

    @abstractmethod
    def fetch(self) -> list[RawRecord]:
        """Kaynaktan veriyi çekip RawRecord listesi döndürür."""
