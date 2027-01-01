"""Separate original observations from evidence applicable to the requested entity."""
from __future__ import annotations

from datetime import datetime, timezone

from uuid import UUID

from common.envelope import CollectionEnvelope
from ..targets import parse_target, same_url, url_key
from .models import EvidenceObservation, ReputationEvidenceContext

FIELDS = {
    "phishing": "phishing_indicators",
    "malware": "malware_indicators",
    "blacklist": "blacklist_matches",
}
CONTEXT_CODE = "REP_CONTEXT_ONLY"


def scope_version(evidence: ReputationEvidenceContext | None) -> str:
    return "verified-v2" if evidence and evidence.providers else "raw-v2"


def check_identity(envelope: CollectionEnvelope, proof: ReputationEvidenceContext) -> None:
    """The same checks apply to direct analyzer and historical snapshot calls."""
    expected = {
        "collection_id": UUID(str(envelope.collection_id)),
        "assessment_id": UUID(str(envelope.assessment_id)),
        "entity": envelope.target,
        "collection_status": envelope.collection_status,
        "observed_at": datetime.fromisoformat(envelope.collected_at.replace("Z", "+00:00")),
    }
    for key, value in expected.items():
        if getattr(proof, key) != value:
            raise ValueError(f"Evidence {key} mismatch")


def _ip_target(entity: str) -> bool:
    try:
        return parse_target(entity).type == "ip"
    except ValueError:
        return False


def _scope(entity: str, obs: EvidenceObservation) -> str:
    if obs.provider == "alienvault_otx" or obs.value_type in {"pulse_name", "malware_family"}:
        return "campaign_context"
    try:
        target = parse_target(entity)
        if obs.indicator_category == "blacklist":
            if obs.provider == "abuseipdb" and target.type == "ip":
                return "exact_ip"
            if obs.provider in {"openphish", "urlhaus"} and target.type == "url":
                return "exact_url"
            return "unknown"
        if obs.value_type == "target" and target.type != "url":
            other = parse_target(obs.value)
            if other.type == target.type and other.host == target.host:
                return "exact_" + target.type
        if target.type == "url" and same_url(entity, obs.value):
            return "exact_url"
        key = url_key(obs.value)
        if key and key[1] == target.host:
            return "hosted_content"
    except ValueError:
        return "unknown"
    return "related_indicator"


def bind_observation(
    obs: EvidenceObservation, entity: str, metadata: tuple[str, str | None] | None,
) -> EvidenceObservation:
    activity, raw = metadata or ("unknown", None)
    seen = None
    if isinstance(raw, str) and raw:
        try:
            date = datetime.fromisoformat(raw.replace(" UTC", "+00:00").replace("Z", "+00:00"))
            if date.tzinfo is not None:
                seen = date.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            pass
    return EvidenceObservation(
        **obs.model_dump(exclude={"scope", "activity", "last_seen"}),
        scope=_scope(entity, obs), activity=activity, last_seen=seen,
    )


def direct_observation(obs: EvidenceObservation, evidence: ReputationEvidenceContext) -> bool:
    # Never trust a serialized scope label without checking its target.
    scope = _scope(evidence.entity, obs)
    if not scope.startswith("exact_") or obs.scope not in ("unknown", scope):
        return False
    if obs.last_seen and obs.last_seen > evidence.observed_at:
        return False
    if obs.provider == "urlhaus" and obs.indicator_category == "malware":
        return obs.activity == "online" and obs.scope == "exact_url"
    return obs.activity != "offline"


def applicable(
    data: dict, entity: str, evidence: ReputationEvidenceContext | None = None,
    *, candidates: bool = False,
) -> dict:
    """Return a new view for rules, scoring and snapshot deltas. Keep raw data intact."""
    result = {**data, "indicators": [dict(item) for item in data["indicators"]]}
    allowed = {field: set() for field in FIELDS.values()}
    supported = set()
    if evidence and entity != evidence.entity:
        raise ValueError("Evidence entity mismatch")
    if evidence and evidence.providers:
        for provider in evidence.providers:
            direct = [o for o in provider.observations if direct_observation(o, evidence)]
            categories = {o.indicator_category for o in direct}
            if provider.provider == "urlhaus":
                has_support = "malware" in categories
            else:
                has_support = bool(categories - {"blacklist"})
            if has_support:
                supported.add(provider.provider)
            for obs in direct:
                if (obs.indicator_category == "blacklist"
                        and provider.provider in {"urlhaus", "openphish"}
                        and provider.provider not in supported):
                    continue
                allowed[FIELDS[obs.indicator_category]].add(obs.value)
    else:
        # Raw arrays have no owners. Keep exact candidates for the two-step
        # analyzer API. Scoring and snapshots require stronger attribution.
        names = {i["provider"] for i in data["indicators"]}
        positive = {i["provider"] for i in data["indicators"] if i["verdict"] == "malicious"}
        for field, feed in (("malware_indicators", "urlhaus"),
                            ("phishing_indicators", "openphish")):
            for value in data[field]:
                exact_url = same_url(value, entity)
                if value != entity and not exact_url:
                    continue
                if candidates and ("virustotal" in names or (feed in positive and exact_url)):
                    allowed[field].add(value)
                if feed == "openphish" and feed in names and exact_url:
                    if feed in positive or "alienvault_otx" not in names:
                        allowed[field].add(value)
                        supported.add(feed)
                if feed == "urlhaus" and feed in positive and exact_url and candidates:
                    supported.add(feed)
                if "virustotal" in names and not names.intersection({"alienvault_otx", feed}):
                    allowed[field].add(value)
        if "abuseipdb" in names and _ip_target(entity):
            supported.add("abuseipdb")
        allowed["blacklist_matches"].update(
            value for value in data["blacklist_matches"] if value in supported
        )

    # A standalone verdict with no associated feed records is independent.
    # A verdict derived from a feed must be backed by an eligible exact row.
    feed_rows = {
        "urlhaus": data["malware_indicators"],
        "openphish": data["phishing_indicators"],
        "alienvault_otx": data["malware_indicators"] or data["phishing_indicators"],
    }
    if evidence and evidence.providers:
        for provider in evidence.providers:
            if provider.provider in feed_rows:
                feed_rows[provider.provider] = provider.observations
    for item in result["indicators"]:
        name = item["provider"]
        if name == "abuseipdb" and not _ip_target(entity):
            item["verdict"] = "unknown"
        # A legacy URLhaus verdict cannot establish that a file is still online.
        if (name == "urlhaus" and item["verdict"] in {"malicious", "suspicious"}
                and name not in supported):
            item["verdict"] = "unknown"
        if (feed_rows.get(name) and name not in supported
                and item["verdict"] in {"malicious", "suspicious"}):
            item["verdict"] = "unknown"
    for field, values in allowed.items():
        result[field] = [v for v in data[field] if v in values]
    return result


def contextual_sources(evidence: ReputationEvidenceContext | None) -> list[str]:
    if evidence is None:
        return []
    return sorted({p.provider for p in evidence.providers
                   if any(not direct_observation(o, evidence) for o in p.observations)})
