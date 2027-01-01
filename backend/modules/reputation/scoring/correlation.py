"""Reputation bulgularının tekil kanıtlar üzerinden ilişkilendirilmesi."""

from __future__ import annotations

from collections import defaultdict
from types import MappingProxyType

from ..analyzers.findings import ReputationAnalysis
from ..targets import url_key
from .context import direct_context, resolved_findings
from .config import ScoringConfig
from .models import ReputationScoringContext, RiskContribution

RISK_WEIGHT_FIELDS = MappingProxyType({
    "REP_MALICIOUS_VERDICT": "malicious_verdict",
    "REP_MULTIPLE_MALICIOUS": "multiple_malicious",
    "REP_SUSPICIOUS_VERDICT": "suspicious",
    "REP_BLACKLIST_MATCH": "blacklist",
    "REP_PHISHING_DETECTED": "phishing",
    "REP_MALWARE_DETECTED": "malware",
})
_VERDICTS = {
    "malicious_verdict": "malicious",
    "multiple_malicious": "malicious",
    "suspicious": "suspicious",
}
Event = tuple[str, str]


def _validate_pair(analysis: ReputationAnalysis, context: ReputationScoringContext) -> None:
    for field in ("assessment_id", "collection_id", "entity", "collection_status"):
        if getattr(analysis, field) != getattr(context, field):
            raise ValueError(f"Analysis/context {field} mismatch")
    if any(f.entity != context.entity for f in analysis.findings):
        raise ValueError("Finding entity mismatch")


def _event(kind: str, value: str) -> Event:
    """Sadece URL olan target değerleri URL gözlemleriyle eşleşir."""
    value = value.strip()
    if kind in {"url", "target"}:
        key = url_key(value)
        if key is not None:
            return "url", repr(key)
    if kind in {"blacklist_name", "provider_match"}:
        value = value.lower()
    return kind, value


def _evidence_index(context: ReputationScoringContext):
    """Tekil gözlem düğümlerini birleştir. Toplu bulgular bağlantı oluşturmaz."""
    categories: dict[str, set[Event]] = defaultdict(set)
    owners: dict[str, set[Event]] = defaultdict(set)
    evidence = context.evidence_context
    if evidence is None:
        return categories, owners

    for provider in evidence.providers:
        name = provider.provider
        observations = [
            (obs.indicator_category, _event(obs.value_type, obs.value))
            for obs in provider.observations
        ]
        urls = {key for _, key in observations if key[0] == "url"}
        for category, key in observations:
            # URL yoksa aynı URLhaus sonucundaki liste adları tek kanıttır.
            # Bu anahtar yalnızca bu collection içindeki eşleştirmede kullanılır.
            if name == "urlhaus" and not urls and category == "blacklist":
                key = ("provider_blacklist", name)
            # Liste etiketleri, aynı sorgudaki URL eşleşmelerinin özeti.
            # Etiketi sağlayıcılar arasında köprü olarak kullanma.
            if (category == "blacklist" and key[0] == "blacklist_name"
                    and name in {"urlhaus", "openphish"} and urls):
                if len(urls) == 1:
                    categories[category].update(urls)
                # Birden fazla URL varsa etiket tekil olaya bağlanamaz.
                continue
            categories[category].add(key)
            owners[name].add(key)
    return categories, owners


def _excluded_reason(finding) -> str | None:
    if finding.code in {"REP_VERDICT_CONFLICT", "REP_NEW_VERDICT_CONFLICT"}:
        return "Verdict conflict affects confidence only"
    if finding.is_anomaly or finding.category == "anomaly":
        return "Anomaly has no separate risk bonus"
    if finding.category == "data_quality":
        return "Data quality does not add risk"
    if finding.code not in RISK_WEIGHT_FIELDS:
        return "Unknown risk code"
    return None


def correlate_findings(
    analysis: ReputationAnalysis,
    context: ReputationScoringContext,
    *,
    config: ScoringConfig | None = None,
) -> tuple[RiskContribution, ...]:
    """Her kural için tek aday üret, doğrulanmış ayrı olayları koru."""
    _validate_pair(analysis, context)
    raw_verdicts = context.provider_verdicts
    original = {
        "phishing": context.phishing_indicators,
        "malware": context.malware_indicators,
        "blacklist": context.blacklist_matches,
    }
    original_context = context
    context = direct_context(context)
    weights = (config or ScoringConfig()).risk_weights
    groups, owners = _evidence_index(context)
    indicators = {
        "phishing": context.phishing_indicators,
        "malware": context.malware_indicators,
        "blacklist": context.blacklist_matches,
    }
    points: dict[str, float] = {}
    reasons: dict[str, str] = {}
    events: dict[str, set[Event]] = defaultdict(set)
    evidence = context.evidence_context
    complete = evidence is not None and evidence.provenance_status == "complete"
    # Her kodu bir kez değerlendir. Eksik bir tekrar daha önce doğrulanan
    # desteği silemez. Açıkça verilen tüm isimleri çelişki kontrolünde tut.
    named_by_code: dict[str, set[str]] = defaultdict(set)
    unnamed: set[str] = set()
    for finding in resolved_findings(analysis, original_context, context):
        code = finding.code
        reason = _excluded_reason(finding)
        if reason:
            reasons[code] = min(reason, reasons.get(code, reason))
            continue
        names = {p.strip().lower() for p in finding.providers}
        named_by_code[code].update(names)
        if not names:
            unnamed.add(code)

    for code, named in sorted(named_by_code.items()):
        field = RISK_WEIGHT_FIELDS[code]
        points[code] = getattr(weights, field)
        reasons.pop(code, None)
        if context.collection_status == "failed":
            reasons[code] = "Failed collection"
            continue
        if field in _VERDICTS:
            verdict = _VERDICTS[field]
            matching = {
                name for name, result in context.provider_verdicts.items()
                if result == verdict
            }
            supported = matching if code in unnamed else named & matching
            conflicts = {
                p for p in named
                if context.provider_verdicts.get(p) not in (None, "unknown", verdict)
            }
            # Unknown tek başına destek sağlamaz. Geçerli desteği de geçersiz kılmaz.
            missing = named.difference(context.provider_verdicts)
            if not supported and not conflicts and not missing and any(
                raw_verdicts.get(p) == verdict for p in named or raw_verdicts
            ):
                reasons[code] = "No direct, current provider verdict"
                continue
            if conflicts or (complete and (not supported or missing)):
                raise ValueError(f"{code}: provider verdict mismatch")
            if field == "multiple_malicious" and len(matching) < 2:
                if complete:
                    raise ValueError(f"{code}: multiple malicious providers required")
                reasons[code] = "Insufficient provider evidence for multiple verdicts"
            elif not supported:
                known = set(context.provider_verdicts.values()) - {"unknown"}
                if (
                    code in unnamed and known and not matching
                    and context.collection_status == "success"
                    and context.sources
                    and set(context.sources) == set(context.provider_verdicts)
                    and "unknown" not in context.provider_verdicts.values()
                ):
                    raise ValueError(f"{code}: provider verdict mismatch")
                reasons[code] = "No supporting provider verdict"
            else:
                for name in supported:
                    events[code].update(owners.get(name, ()))
        else:
            if not indicators[field]:
                if complete and not original[field]:
                    raise ValueError(f"{code}: missing {field} indicator")
                reasons[code] = "No supporting indicator in the collection"
            else:
                events[code].update(groups.get(field, ()))
        if points[code] == 0:
            reasons[code] = "Disabled by zero weight"

    ranked = sorted(points, key=lambda code: (-points[code], code))
    selected: set[str] = set()
    assigned: dict[Event, str] = {}
    unverified: list[str] = []

    # Bir toplu bulguya en fazla bir olay ata. Önceki bulgu için
    # başka bir olay varsa ortak olayı daha dar bulguya bırak.
    def assign(code: str, visited: set[Event]) -> bool:
        for event in sorted(events[code]):
            if event in visited:
                continue
            visited.add(event)
            other = assigned.get(event)
            if other is None or assign(other, visited):
                assigned[event] = code
                return True
        return False

    # Malicious karar, destekleyen kaynakların tüm olaylarını zaten içerir.
    # Aynı destek malware, phishing veya blacklist olarak yeniden puanlanmasın.
    shared: set[Event] = set()
    for code in points:
        if code not in reasons and _VERDICTS.get(RISK_WEIGHT_FIELDS[code]) == "malicious":
            shared |= events[code]
    if shared:
        anchor = min(shared)
        for code in points:
            if events[code] & shared:
                events[code] = (events[code] - shared) | {anchor}

    malicious_taken = False
    for code in ranked:
        if code in reasons:
            continue
        malicious = _VERDICTS.get(RISK_WEIGHT_FIELDS[code]) == "malicious"
        if malicious and malicious_taken:
            reasons[code] = "Correlated malicious verdict"
            continue
        malicious_taken |= malicious
        if not events[code]:
            unverified.append(code)
            reasons[code] = "Insufficient evidence for an independent contribution"
        elif assign(code, set()):
            selected.add(code)
        else:
            reasons[code] = "Correlated with an already counted event"

    # Doğrulanmış bağımsız katkıları belirsiz bir adayla değiştirme.
    # Hiçbir olay ayrıştırılamıyorsa tek en güçlü adayı kullan.
    if not selected and unverified:
        winner = unverified[0]
        selected.add(winner)
        reasons[winner] = "Highest standalone risk without independent evidence"

    # Nihai eşleşme sonrasında aynı olayın tüm adaylarına aynı etiketi ver.
    # Sıralı kimlikler URL ve diğer ham değerleri açığa çıkarmaz.
    labels = {event: f"event-{i}" for i, event in enumerate(sorted(assigned), 1)}
    group_by_code = {code: labels[event] for event, code in assigned.items()}
    for code in ranked:
        if code in group_by_code:
            continue
        matches = sorted(events[code].intersection(assigned))
        if matches:
            group_by_code[code] = labels[matches[0]]
        elif code in unverified:
            group_by_code[code] = "unverified"
        else:
            group_by_code[code] = "excluded"

    malicious_codes = ("REP_MALICIOUS_VERDICT", "REP_MULTIPLE_MALICIOUS")
    for code in malicious_codes:
        if reasons.get(code) == "Correlated malicious verdict":
            other = next(c for c in malicious_codes if c != code)
            group_by_code[code] = group_by_code[other]

    return tuple(
        RiskContribution(
            code=code,
            group=group_by_code.get(code, "excluded"),
            points=points.get(code, 0.0),
            included=code in selected,
            reason=reasons.get(code, "Highest eligible contribution for distinct evidence"),
        )
        for code in sorted(selected.union(reasons.keys()))
    )
