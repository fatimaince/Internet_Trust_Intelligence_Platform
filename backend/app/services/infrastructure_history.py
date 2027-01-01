"""Aynı domain'in önceki analizlerini veritabanından toplu yükler.

Yalnızca DNS'i başarıyla çözülmüş ve tamamlanmış analizler baseline olabilir.
Önce aday analizler, feature'lar, IP'ler ve ASN kayıtları toplu sorgulanır; böylece
analiz başına üç ayrı veritabanı isteği yapılmaz.
"""
from __future__ import annotations

from collections import defaultdict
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


def load_history(
    client: Any,
    domain: str,
    *,
    exclude_analysis_id: str | None = None,
    limit: int = 5,
) -> list[Snapshot]:
    """En yeniden eskiye doğru en fazla limit geçerli snapshot döndürür."""
    if limit <= 0:
        return []

    candidates = [
        row
        for row in AnalysisRepository(client).list_recent(
            limit=limit * 3 + 5, domain=domain, module="infrastructure"
        )
        if row.get("status") == "completed" and row.get("id") != exclude_analysis_id
    ]
    if not candidates:
        return []

    candidate_ids = [str(row["id"]) for row in candidates]
    feature_rows = FeatureRepository(client).get_many(candidate_ids)

    eligible: list[tuple[dict, datetime]] = []
    for row in candidates:
        features = (feature_rows.get(str(row["id"])) or {}).get("features") or {}
        if features.get("dns_status") != "resolved":
            continue
        observed = _parse_dt(features.get("observed_at"))
        if observed is not None:
            eligible.append((row, observed))

    selected = eligible[:limit]
    selected_ids = [str(row["id"]) for row, _ in selected]
    if not selected_ids:
        return []

    ips_by_analysis: dict[str, list[dict]] = defaultdict(list)
    asns_by_analysis: dict[str, list[dict]] = defaultdict(list)

    for row in IpAddressRepository(client).list_for_analyses(selected_ids):
        ips_by_analysis[str(row.get("analysis_id"))].append(row)
    for row in AsnRecordRepository(client).list_for_analyses(selected_ids):
        asns_by_analysis[str(row.get("analysis_id"))].append(row)

    snapshots = [
        snapshot_from_rows(
            str(row["id"]),
            observed,
            ips_by_analysis.get(str(row["id"]), []),
            asns_by_analysis.get(str(row["id"]), []),
        )
        for row, observed in selected
    ]
    snapshots.sort(key=lambda snapshot: snapshot.observed_at, reverse=True)
    return snapshots
