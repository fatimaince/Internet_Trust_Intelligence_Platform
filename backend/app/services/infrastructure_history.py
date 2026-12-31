"""Aynı domain'in önceki analizlerini veritabanından yükler.

Yalnızca DNS'i başarıyla çözülmüş (dns_status='resolved') ve tamamlanmış analizler baseline olabilir; aksi hâlde
başarısız bir sorgu "tüm IP'ler kayboldu" gibi yapay bir değişim üretirdi.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.database.repositories import (
    AnalysisRepository, AsnRecordRepository, FeatureRepository, IpAddressRepository,
)

from modules.infrastructure.anomaly.snapshot import Snapshot, snapshot_from_rows


def _parse_dt(value) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def load_history(client: Any, domain: str, *, exclude_analysis_id: str | None = None, limit: int = 5) -> list[Snapshot]:
    """En yeniden eskiye doğru en fazla `limit` geçerli snapshot döndürür."""
    analyses = AnalysisRepository(client)
    features = FeatureRepository(client)
    out: list[Snapshot] = []
    for row in analyses.list_recent(limit=limit * 3 + 5, domain=domain, module="infrastructure"):
        if len(out) >= limit:
            break
        if row.get("status") != "completed" or row.get("id") == exclude_analysis_id:
            continue
        feat = features.get(row["id"])
        data = (feat or {}).get("features") or {}
        if data.get("dns_status") != "resolved":
            continue
        observed = _parse_dt(data.get("observed_at"))
        if observed is None:
            continue
        ips = IpAddressRepository(client).list_for_analysis(row["id"])
        asns = AsnRecordRepository(client).list_for_analysis(row["id"])
        out.append(snapshot_from_rows(row["id"], observed, ips, asns))
    out.sort(key=lambda s: s.observed_at, reverse=True)
    return out
