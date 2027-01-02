"""Build public evidence from verified Reputation inputs without new lookups."""
from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit
from uuid import UUID

from app.schemas.integration import EvidenceItem

from ..analyzers.findings import ReputationFinding
from ..anomaly.snapshot import ReputationSnapshot
from ..scoring.models import ReputationScoringContext
from ..targets import parse_target
from ..scoring.context import direct_context
from .evaluation import CONTEXT_CODE, direct_observation, scope_version
from .builder import VALUE_TYPE_MAPPING

COLLECTION = "reputation_collection"
HISTORY = "reputation_history"
MAX_ITEMS = 10
VERDICTS = {
    "REP_MALICIOUS_VERDICT": {"malicious"},
    "REP_MULTIPLE_MALICIOUS": {"malicious"},
    "REP_SUSPICIOUS_VERDICT": {"suspicious"},
    "REP_VERDICT_CONFLICT": {"malicious", "harmless"},
    "REP_NEW_MALICIOUS_VERDICT": {"malicious"},
    "REP_NEW_VERDICT_CONFLICT": {"malicious", "harmless"},
    "REP_MALICIOUS_RATIO_SPIKE": {"malicious", "harmless", "suspicious"},
}
CATEGORIES = {
    "REP_BLACKLIST_MATCH": "blacklist",
    "REP_NEW_BLACKLIST_MATCH": "blacklist",
    "REP_PHISHING_DETECTED": "phishing",
    "REP_NEW_PHISHING_INDICATOR": "phishing",
    "REP_MALWARE_DETECTED": "malware",
    "REP_NEW_MALWARE_INDICATOR": "malware",
}
# Puan eklemeyen kaynak bilgileri: kod -> (açıklama, ek alanlar).
NOTE_CODES = {
    "REP_WEAK_SIGNAL": ("karar eşiğinin altında uyarı.", {"below_threshold": True}),
    "REP_SITE_VERDICT": ("sayfanın bulunduğu site işaretlenmiş.", {"site_verdict": True}),
    "REP_OUTDATED_SCAN": ("temiz sonuç eski bir taramaya ait.", {"outdated_scan": True}),
}
QUALITY = {"REP_PARTIAL_COLLECTION", "REP_INSUFFICIENT_DATA", "REP_NO_BASELINE"}
_SECRET = re.compile(
    r"(?i)(?:token|password|passwd|secret|credential|authorization|api[-_ ]?key|"
    r"access[-_ ]?key|cookie|bearer|session|signature|private[-_ ]?key|"
    r"\b(?:key|auth|pwd|sig)\s*[:=]|[a-z0-9_-]{36,})"
)


def safe_value(value: str) -> str:
    """Keep URL path case. Expose no credentials, fragments or opaque query values."""
    value = value.strip()
    if "://" not in value:
        if _SECRET.search(unquote(value)) or any(c in value for c in "@?#\r\n"):
            return "[redacted]"
        return value
    try:
        url = urlsplit(value)
        if url.scheme not in {"http", "https"} or not url.hostname:
            return "[redacted]"
        host = url.netloc.rsplit("@", 1)[-1]
        if any(c in host for c in " \\%") or _SECRET.search(host):
            return "[redacted]"
        path = url.path
        if _SECRET.search(unquote(path)) or "@" in unquote(path):
            path = "/[redacted]"
        query = []
        for key, val in parse_qsl(url.query, keep_blank_values=True, max_num_fields=100):
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", key):
                key = "param"
            if key.lower() not in {"page", "lang", "q", "id", "view", "safe"} or (
                _SECRET.search(unquote(val)) or not re.fullmatch(r"[\w.-]{0,32}", val)
            ):
                val = "[redacted]"
            query.append((key, val))
        return urlunsplit((url.scheme, host, path, urlencode(query), ""))
    except ValueError:
        return "[redacted]"


def _source(name: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9_]{1,64}", name)
                and name not in {COLLECTION, HISTORY} and not _SECRET.search(name))


def _public_source(name: str) -> str | None:
    """URL-based feed names expose only their host, never a credential or path."""
    if _source(name):
        return name
    if name.startswith(("https://", "http://")):
        hostname = urlsplit(safe_value(name)).hostname
        if hostname and re.fullmatch(r"[a-z0-9.-]+", hostname):
            return hostname
    return None


def _values(context: ReputationScoringContext | ReputationSnapshot, category: str) -> frozenset[str]:
    return {
        "blacklist": context.blacklist_matches,
        "phishing": context.phishing_indicators,
        "malware": context.malware_indicators,
    }[category]


def _check_context(context: ReputationScoringContext) -> None:
    ev = context.evidence_context
    if context.sources and set(context.provider_verdicts).difference(context.sources):
        raise ValueError("Provider outside collection sources")
    if ev is None:
        return
    for field in ("assessment_id", "collection_id", "entity", "observed_at", "collection_status"):
        if getattr(ev, field) != getattr(context, field):
            raise ValueError(f"Evidence {field} mismatch")
    for provider in ev.providers:
        name = provider.provider
        if name not in context.sources:
            raise ValueError("Evidence source mismatch")
        if context.provider_verdicts.get(name, provider.verdict) != provider.verdict:
            raise ValueError("Evidence verdict mismatch")
        for obs in provider.observations:
            if obs.provider != name:
                raise ValueError("Observation source mismatch")
            if obs.value not in _values(context, obs.indicator_category):
                raise ValueError("Observation value mismatch")


def _history(finding, context, history):
    basis = finding.basis
    current = context.collection_id
    if str(basis.get("current_collection_id", current)) != str(current):
        raise ValueError("current_collection_id mismatch")
    if "current_observed_at" in basis and (
        datetime.fromisoformat(str(basis["current_observed_at"])) != context.observed_at
    ):
        raise ValueError("current_observed_at mismatch")
    previous = UUID(str(basis.get("previous_collection_id")))
    if previous == current:
        raise ValueError("Duplicate collection identity")
    snapshot = history.get(previous) if history else None
    when = snapshot.observed_at if snapshot else None
    if "previous_observed_at" in basis:
        when = datetime.fromisoformat(str(basis["previous_observed_at"]))
    if when is not None and (when.tzinfo is None or when >= context.observed_at):
        raise ValueError("Invalid previous observation time")
    if snapshot and snapshot.scope_version != scope_version(context.evidence_context):
        raise ValueError("Historical snapshot scope mismatch")
    if snapshot and (
        snapshot.collection_id != previous or snapshot.entity != context.entity
        or snapshot.observed_at != when or snapshot.collection_status == "failed"
        or snapshot.target_type != parse_target(context.entity).type
    ):
        raise ValueError("Inconsistent historical snapshot")
    raw: dict[str, object] = {"previous_collection_id": str(previous), "current_collection_id": str(current)}
    if finding.code == "REP_MALICIOUS_RATIO_SPIKE":
        for key in ("previous_ratio", "current_ratio"):
            value = basis.get(key)
            if type(value) not in (int, float) or not 0 <= value <= 1:
                raise ValueError("Invalid comparison ratio")
            raw[key] = value
    if finding.code == "REP_NEW_VERDICT_CONFLICT":
        for key in ("previous_conflict", "current_conflict"):
            if type(basis.get(key)) is not bool:
                raise ValueError("Invalid conflict flag")
            raw[key] = basis[key]
    if snapshot and finding.code in {"REP_MALICIOUS_RATIO_SPIKE", "REP_NEW_VERDICT_CONFLICT"}:
        names = {p.strip().lower() for p in finding.providers}
        for prefix, source in (("previous", snapshot), ("current", context)):
            votes = [source.provider_verdicts.get(name) for name in names]
            if not votes or None in votes or "unknown" in votes:
                raise ValueError("Missing comparable provider verdict")
            if finding.code == "REP_NEW_VERDICT_CONFLICT":
                conflict = "malicious" in votes and "harmless" in votes
                if raw[prefix + "_conflict"] != conflict:
                    raise ValueError("Conflict mismatch")
            elif abs(basis[prefix + "_ratio"] - votes.count("malicious") / len(votes)) > 1e-9:
                raise ValueError("Ratio mismatch")
    return snapshot, when, raw


def _observations(finding, context, category, snapshot):
    values = _values(context, category)
    if finding.code.startswith("REP_NEW_"):
        # Only indicator deltas require identical coverage. Verdict changes
        # may use the common providers of two partial collections.
        if snapshot is not None and (
            context.collection_status != "success"
            or snapshot.collection_status != "success"
            or not context.provider_verdicts
            or context.provider_verdicts.keys() != snapshot.provider_verdicts.keys()
        ):
            raise ValueError("Indicator snapshots are not comparable")
        field = "new_matches" if category == "blacklist" else "new_indicators"
        items = finding.basis.get(field)
        if items is None and snapshot is not None:
            items = values - _values(snapshot, category)
        if not isinstance(items, (list, tuple, set, frozenset)):
            raise ValueError("Missing anomaly indicators")
        wanted = set(items)
        if not wanted <= values or (snapshot and wanted & _values(snapshot, category)):
            raise ValueError("New indicators contradict collection history")
        values = wanted
    evidence = context.evidence_context
    rows = set()
    if evidence:
        for provider in evidence.providers:
            for obs in provider.observations:
                if obs.indicator_category != category or obs.value not in values:
                    continue
                if not _source(obs.provider):
                    continue
                expected = VALUE_TYPE_MAPPING.get((obs.provider, category))
                if expected is None:
                    continue
                if expected != obs.value_type:
                    raise ValueError("Provider indicator type mismatch")
                rows.add((obs.provider, obs.value_type, obs.value))
    return sorted(rows), values - {value for _, _, value in rows}


def build_finding_evidence(
    finding: ReputationFinding,
    context: ReputationScoringContext,
    *,
    history: Mapping[UUID, ReputationSnapshot] | None = None,
) -> list[EvidenceItem]:
    """Keep current observations and historical comparisons separate."""
    if finding.entity != context.entity:
        raise ValueError("Finding entity mismatch")
    _check_context(context)
    code = finding.code
    if code not in VERDICTS and code not in CATEGORIES and code not in QUALITY and code != CONTEXT_CODE and code not in NOTE_CODES:
        return []
    entity = safe_value(context.entity)
    items: list[EvidenceItem] = []

    def emit(source, description, raw, *, when=None, historical=False):
        items.append(EvidenceItem(
            source=source, entity=entity, observed_at=when or context.observed_at,
            description=description[:300], raw=raw,
            severity="info" if historical else finding.severity,
        ))

    if code == CONTEXT_CODE:
        evidence = context.evidence_context
        if evidence:
            summaries = set()
            for provider in evidence.providers:
                if not _source(provider.provider):
                    continue
                for obs in provider.observations:
                    if direct_observation(obs, evidence):
                        continue
                    if obs.scope == "campaign_context":
                        message = "Kampanya raporunda ilişki var. Doğrudan hedef tespiti yok."
                    elif obs.activity == "offline":
                        message = "Geçmiş URL kaydı çevrimdışı. Güncel tehdit olarak sayılmadı."
                    elif obs.scope == "hosted_content":
                        message = "Aynı sunucuda farklı bir URL kaydı bulundu."
                    else:
                        message = "Kaydın hedefle ilişkisi veya güncelliği doğrulanamadı."
                    summaries.add((provider.provider, message))
            for source, message in sorted(summaries):
                emit(source, message, {"scope_context": True})
        if not items:
            emit(COLLECTION, "Doğrulanmamış ek kayıtlar puanlanmadı.", {})
        if len(items) > MAX_ITEMS:
            omitted = len(items) - MAX_ITEMS + 1
            items = items[:MAX_ITEMS - 1]
            emit(COLLECTION, "Ek bağlamsal kayıtlar.", {"omitted_count": omitted})
        return items

    if code in NOTE_CODES:
        text, raw = NOTE_CODES[code]
        for name in sorted(finding.providers):
            if context.sources and name not in context.sources:
                raise ValueError("Finding provider outside collection sources")
            source = _public_source(name)
            if source is not None:
                emit(source, f"{source}: {text}", dict(raw))
        return items

    if code in QUALITY:
        if str(finding.basis.get("current_collection_id", context.collection_id)) != str(context.collection_id):
            raise ValueError("current_collection_id mismatch")
        if finding.basis.get("collection_status", context.collection_status) != context.collection_status:
            raise ValueError("Collection status mismatch")
        if code == "REP_NO_BASELINE":
            emit(COLLECTION, "No comparable baseline available.", {
                "collection_status": context.collection_status, "usable_baselines": 0,
            })
        else:
            emit(COLLECTION, "Collection status: " + context.collection_status,
                 {"collection_status": context.collection_status})
        return items

    context = direct_context(context)
    snapshot = None
    previous_time = None
    comparison = {}
    if code.startswith("REP_NEW_") or code == "REP_MALICIOUS_RATIO_SPIKE":
        snapshot, previous_time, comparison = _history(finding, context, history)

    if code in VERDICTS:
        accepted = VERDICTS[code]
        names = {p.strip().lower() for p in finding.providers}
        if not names and not comparison:
            names = {p for p, v in context.provider_verdicts.items() if v in accepted}
        for name in sorted(names):
            verdict = context.provider_verdicts.get(name)
            if verdict in (None, "unknown"):
                if context.sources and name not in context.sources:
                    raise ValueError("Finding provider outside collection sources")
                continue
            if verdict not in accepted:
                if code == "REP_NEW_VERDICT_CONFLICT" and verdict == "suspicious":
                    continue
                raise ValueError("Finding provider verdict mismatch")
            source = _public_source(name)
            if source is None:
                continue
            emit(source, f"{source}: {verdict}", {"verdict": verdict, **comparison})
            if snapshot and code == "REP_NEW_MALICIOUS_VERDICT":
                old = snapshot.provider_verdicts.get(name)
                if old != "harmless":
                    raise ValueError("Previous verdict mismatch")
                emit(HISTORY, f"Previous verdict for {source}: {old}", {
                    **comparison, "provider": source, "previous_verdict": old,
                }, when=previous_time, historical=True)
    else:
        category = CATEGORIES[code]
        rows, unlinked = _observations(finding, context, category, snapshot)
        for provider, kind, value in rows:
            public = safe_value(value)
            emit(provider, f"{category}: {public}", {
                "indicator_category": category, "value_type": kind, "value": public,
                **comparison,
            })
        for value in sorted(unlinked):
            public = safe_value(value)
            emit(COLLECTION, f"{category}: {public} (unattributed)", {
                "indicator_category": category, "value": public,
                "collection_status": context.collection_status, **comparison,
            })

    if comparison and (snapshot is None or code != "REP_NEW_MALICIOUS_VERDICT"):
        emit(HISTORY, "Historical comparison." if snapshot else "Comparison without snapshot.",
             comparison, when=previous_time, historical=True)
    if not items:
        emit(COLLECTION, "No verified provider attribution.",
             {"collection_status": context.collection_status})
    if len(items) > MAX_ITEMS:
        # Reserve one historical item and one summary, preserving current order.
        total = len(items)
        past = next((item for item in items if item.source == HISTORY), None)
        if past is None:
            items = items[:MAX_ITEMS - 1]
        else:
            current = [item for item in items if item.source != HISTORY]
            items = current[:MAX_ITEMS - 2] + [past]
        count = total - len(items)
        emit(COLLECTION, f"{count} additional evidence items omitted.", {"omitted_count": count})
    return items
