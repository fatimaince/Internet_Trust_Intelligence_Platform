"""Toplanan ham kayıtları Supabase'e (ya da test için yerel dosyaya) yazar."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from .collectors import RawRecord

log = logging.getLogger(__name__)
BATCH_SIZE = 500


class SupabaseStore:
    def __init__(self, url: str, service_key: str, client=None):
        if client is None:
            from supabase import create_client  # pip install supabase
            client = create_client(url, service_key)
        self.db = client
        self._source_ids: dict[str, int] = {}

    def source_id(self, name: str) -> int:
        if name not in self._source_ids:
            res = self.db.table("reputation_sources").select("id").eq("name", name).execute()
            if not res.data:
                raise ValueError(f"reputation_sources içinde '{name}' yok - migration'ı çalıştırdınız mı?")
            self._source_ids[name] = res.data[0]["id"]
        return self._source_ids[name]

    def start_run(self, source: str) -> int:
        res = self.db.table("reputation_collector_runs").insert(
            {"source_id": self.source_id(source)}
        ).execute()
        return res.data[0]["id"]

    def finish_run(self, run_id: int, status: str, count: int = 0, error: str | None = None) -> None:
        self.db.table("reputation_collector_runs").update({
            "status": status,
            "fetched_count": count,
            "error_message": error,
            "finished_at": datetime.now(timezone.utc).isoformat(),
        }).eq("id", run_id).execute()

    def save_raw(self, source: str, records: list[RawRecord]) -> int:
        sid = self.source_id(source)
        rows = [{
            "source_id": sid,
            "indicator": r.indicator,
            "indicator_type": r.indicator_type,
            "payload": r.payload,
            "payload_hash": r.payload_hash,
        } for r in records]
        for i in range(0, len(rows), BATCH_SIZE):
            self.db.table("reputation_raw").upsert(
                rows[i:i + BATCH_SIZE],
                on_conflict="source_id,indicator,payload_hash",
                ignore_duplicates=True,
            ).execute()
        return len(rows)


class JsonlStore:
    """Supabase'e bağlanmadan denemek için: kayıtları data/<kaynak>.jsonl dosyasına yazar."""

    def __init__(self, folder: str = "data"):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)

    def start_run(self, source: str) -> int:
        return 0

    def finish_run(self, run_id: int, status: str, count: int = 0, error: str | None = None) -> None:
        log.info("run bitti: status=%s count=%s error=%s", status, count, error)

    def save_raw(self, source: str, records: list[RawRecord]) -> int:
        path = self.folder / f"{source}.jsonl"
        now = datetime.now(timezone.utc).isoformat()
        with path.open("a", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps({
                    "indicator": r.indicator,
                    "indicator_type": r.indicator_type,
                    "payload": r.payload,
                    "payload_hash": r.payload_hash,
                    "fetched_at": now,
                }, ensure_ascii=False) + "\n")
        return len(records)
