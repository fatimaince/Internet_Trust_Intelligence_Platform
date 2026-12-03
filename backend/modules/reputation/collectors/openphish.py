"""OpenPhish community feed - phishing URL'leri (anahtar gerekmez).

Düz metin, her satırda bir URL. Feed birkaç saatte bir güncellenir;
daha sık çekmeye gerek yok.
"""
from __future__ import annotations

from .base import BaseCollector, RawRecord, host_of


class OpenPhishCollector(BaseCollector):
    name = "openphish"
    FEED_URL = "https://openphish.com/feed.txt"

    def fetch(self) -> list[RawRecord]:
        resp = self._get(self.FEED_URL)
        seen: set[str] = set()
        records = []
        for line in resp.text.splitlines():
            url = line.strip()
            if not url or url.startswith("#") or url in seen:
                continue
            seen.add(url)
            records.append(RawRecord(
                indicator=url,
                indicator_type="url",
                payload={"host": host_of(url), "category": "phishing"},
            ))
        return records
