"""Store and restore comparable snapshots without keeping any indicator text."""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from ..targets import url_key
from .snapshot import ReputationSnapshot

CATEGORIES = {
    "blacklist": "blacklist_matches",
    "phishing": "phishing_indicators",
    "malware": "malware_indicators",
}


def _digest(secret: str, *parts: object) -> str:
    message = json.dumps(parts).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def _key_id(secret: str) -> str:
    """Tell apart codes made with different keys without revealing a key."""
    return _digest(secret, "reputation-history-key-v1")[:16]


def _code(secret: str, category: str, value: str) -> str:
    # Equivalent spellings of one URL must not look like a new indicator.
    return _digest(secret, "reputation-indicator-v1", category, url_key(value) or value)


def snapshot_fields(snapshot: ReputationSnapshot, secret: str) -> dict[str, Any]:
    codes = None
    if secret:
        codes = {"key_id": _key_id(secret), **{
            category: sorted({_code(secret, category, v) for v in getattr(snapshot, field)})
            for category, field in CATEGORIES.items()
        }}
    return {
        "scope_version": snapshot.scope_version,
        "provider_verdicts": dict(snapshot.provider_verdicts),
        "indicator_codes": codes,
    }


def snapshot_from_row(
    row: dict[str, Any], current: ReputationSnapshot, secret: str,
) -> ReputationSnapshot | None:
    """Restore an exact-target row. Unusable or older rows are not a baseline.

    Only previous indicators that are also current can be restored. That is
    enough, because the rules ask solely which current indicators are new.
    """
    try:
        if row["provider_verdicts"] is None:
            return None
        codes = row.get("indicator_codes")
        known = bool(secret and codes and hmac.compare_digest(codes["key_id"], _key_id(secret)))
        indicators = {
            field: frozenset(
                v for v in getattr(current, field) if _code(secret, category, v) in codes[category]
            ) for category, field in CATEGORIES.items()
        } if known else {}
        return ReputationSnapshot(
            scope_version=row["scope_version"],
            assessment_id=row["assessment_id"],
            collection_id=row["collection_id"],
            entity=current.entity,
            target_type=current.target_type,
            observed_at=row["collected_at"],
            collection_status=row["collection_status"],
            provider_verdicts=row["provider_verdicts"],
            indicators_known=known,
            **indicators,
        )
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
