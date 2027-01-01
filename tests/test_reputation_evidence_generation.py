"""Doğrulanmış Reputation girdilerinden ortak EvidenceItem üretimi."""

import json
from itertools import islice, product
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from uuid import UUID

import pytest
import requests

from app.schemas.integration import EvidenceItem
from common.envelope import CollectionEnvelope
from modules.reputation.analyzers.engine import analyze_reputation
from modules.reputation.anomaly.snapshot import snapshot_from_record
from modules.reputation.evidence.builder import build_evidence_context
from modules.reputation.providers import BaseProvider, ProviderResult
from modules.reputation.scoring.context import build_scoring_context


TARGET = "https://example.test/Pay"
NOW = datetime(2026, 12, 10, 8, 30, tzinfo=timezone.utc)
COLLECTION = "reputation_collection"
HISTORY = "reputation_history"
M, S, H, U = "malicious", "suspicious", "harmless", "unknown"
PHISH = "REP_PHISHING_DETECTED"
MALWARE = "REP_MALWARE_DETECTED"
BLACKLIST = "REP_BLACKLIST_MATCH"
CHANGED = "REP_NEW_MALICIOUS_VERDICT"
CONTEXT = "REP_CONTEXT_ONLY"
# Host büyük/küçük harfe duyarsızdır. Aynı hedefin geçmişteki farklı yazımı.
OLD = TARGET.replace("example.test", "EXAMPLE.test")
ONLINE = {TARGET: ("online", None), OLD: ("online", None)}


def spellings(count):
    """TARGET dışında, ona eşdeğer ve sıralı URL yazımları üretir."""
    hosts = islice(product(*((c, c.upper()) for c in "example")), 1, count + 1)
    return sorted(TARGET.replace("example", "".join(h)) for h in hosts)


def urlhaus(verdict, *urls, **fields):
    """Doğrudan URLhaus kanıtı tam ve çevrimiçi URL kaydı gerektirir."""
    return ProviderResult("urlhaus", verdict, malware_indicators=list(urls or (TARGET,)),
                          url_metadata=ONLINE, **fields)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Kanıt üretimi ağ veya sağlayıcı çağıramaz")

    for provider in BaseProvider.__subclasses__():
        monkeypatch.setattr(provider, "lookup", forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setattr(requests.Session, "send", forbidden)


def collection(*results, status="success", days_ago=0, target=TARGET):
    raw = {"indicators": [r.indicator() for r in results]}
    for field in ("blacklist_matches", "phishing_indicators", "malware_indicators"):
        raw[field] = list(dict.fromkeys(v for r in results for v in getattr(r, field)))
    return CollectionEnvelope(
        assessment_id=str(UUID(int=100 + days_ago)),
        collection_id=str(UUID(int=200 + days_ago)),
        collected_at=(NOW - timedelta(days=days_ago)).isoformat(),
        module="reputation", target=target, collection_status=status,
        sources=[r.provider for r in results], raw_data=raw,
    )


def case(*results, history=None, provenance="complete", **options):
    envelope = collection(*results, **options)
    record = envelope.model_dump()
    proof = None
    if provenance != "legacy":
        proof = build_evidence_context(envelope, () if provenance == "unavailable" else results)
    context = build_scoring_context(record, evidence_context=proof)
    analysis = analyze_reputation(record, history=history, evidence_context=proof)
    return {f.code: f for f in analysis.findings}, context


def generate(finding, context, **options):
    from modules.reputation.evidence.generation import build_finding_evidence

    items = build_finding_evidence(finding, context, **options)
    assert isinstance(items, list) and len(items) <= 10
    for item in items:
        assert isinstance(item, EvidenceItem)
        assert item.description.strip() and len(item.description) <= 300
        assert item.source.strip()
        assert item.observed_at.utcoffset() == timedelta(0)
        if item.source == HISTORY:
            assert item.severity == "info"
        else:
            assert item.observed_at == context.observed_at
        if context.entity == TARGET:
            assert item.entity == TARGET
        assert EvidenceItem.model_validate_json(item.model_dump_json()) == item
    return items


@pytest.mark.parametrize("code, verdicts, expected", [
    ("REP_MALICIOUS_VERDICT", (M, H, S), {"virustotal": M}),
    ("REP_MULTIPLE_MALICIOUS", (M, M, S), {"virustotal": M, "urlhaus": M}),
    ("REP_SUSPICIOUS_VERDICT", (M, S, H), {"urlhaus": S}),
    ("REP_VERDICT_CONFLICT", (M, S, H), {"virustotal": M, "openphish": H}),
])
def test_verdict_evidence_only_uses_supporting_providers(code, verdicts, expected):
    names = ("virustotal", "urlhaus", "openphish")
    findings, ctx = case(*(
        urlhaus(v) if p == "urlhaus" and v in (M, S) else ProviderResult(p, v)
        for p, v in zip(names, verdicts)
    ))
    items = generate(findings[code], ctx)
    assert len(items) == len(expected)
    assert {e.source: e.raw["verdict"] for e in items} == expected
    assert all(e.severity == findings[code].severity for e in items)


@pytest.mark.parametrize("code, status, verdict, history", [
    ("REP_INSUFFICIENT_DATA", "failed", None, None),
    ("REP_INSUFFICIENT_DATA", "success", U, None),
    ("REP_PARTIAL_COLLECTION", "partial", H, None),
    ("REP_NO_BASELINE", "success", H, []),
])
def test_quality_evidence_summarizes_the_collection(code, status, verdict, history):
    results = [] if verdict is None else [ProviderResult("virustotal", verdict)]
    findings, ctx = case(*results, status=status, history=history)
    items = generate(findings[code], ctx)
    assert [e.source for e in items] == [COLLECTION]
    assert items[0].raw["collection_status"] == status
    if code == "REP_NO_BASELINE":
        assert items[0].raw["usable_baselines"] == 0


@pytest.mark.parametrize("provider, code, category, kind, value", [
    ("urlhaus", BLACKLIST, "blacklist", "blacklist_name", "urlhaus"),
    ("urlhaus", MALWARE, "malware", "url", TARGET),
    ("virustotal", PHISH, "phishing", "target", TARGET),
    ("virustotal", MALWARE, "malware", "target", TARGET),
    ("abuseipdb", BLACKLIST, "blacklist", "provider_match", "abuseipdb"),
    ("openphish", BLACKLIST, "blacklist", "blacklist_name", "openphish"),
    ("openphish", PHISH, "phishing", "url", TARGET),
])
def test_unknown_verdict_keeps_typed_observations(provider, code, category, kind, value):
    field = "blacklist_matches" if category == "blacklist" else category + "_indicators"
    fields = {field: [value, value, f" {value} "]}
    # Liste adı tek başına yetmez. Aynı kaynağın tam URL kaydı da gerekir.
    feed = {"urlhaus": "malware_indicators", "openphish": "phishing_indicators"}.get(provider)
    if feed:
        fields.setdefault(feed, [TARGET])
    result = ProviderResult(
        provider, U, url_metadata=ONLINE if provider == "urlhaus" else {}, **fields,
    )
    target = "8.8.8.8" if provider == "abuseipdb" else TARGET
    findings, ctx = case(result, ProviderResult("other", H), target=target)
    item, = generate(findings[code], ctx)
    assert item.source == provider
    assert item.raw["indicator_category"] == category
    assert item.raw["value_type"] == kind
    assert item.raw["value"] == value


@pytest.mark.parametrize("code, field, value", [
    (PHISH, "phishing_indicators", "Test Pulse"),
    (MALWARE, "malware_indicators", "Test Family"),
])
def test_campaign_records_are_context_and_not_direct_findings(code, field, value):
    findings, ctx = case(
        ProviderResult("alienvault_otx", U, **{field: [value]}), ProviderResult("other", H),
    )
    assert code not in findings
    assert findings[CONTEXT].severity == "info"
    item, = generate(findings[CONTEXT], ctx)
    assert item.source == "alienvault_otx" and item.severity == "info"
    assert item.raw == {"scope_context": True}
    assert value not in item.model_dump_json()


def test_shared_value_keeps_each_source_and_semantic_type_in_its_category():
    findings, ctx = case(
        ProviderResult("virustotal", U, phishing_indicators=[TARGET], malware_indicators=[TARGET]),
        ProviderResult("openphish", U, phishing_indicators=[TARGET]),
        ProviderResult("alienvault_otx", U, phishing_indicators=[TARGET]),
    )
    phishing = generate(findings[PHISH], ctx)
    assert sorted((e.source, e.raw["value_type"], e.raw["value"]) for e in phishing) == [
        ("openphish", "url", TARGET),
        ("virustotal", "target", TARGET),
    ]
    context, = generate(findings[CONTEXT], ctx)
    assert context.source == "alienvault_otx" and context.severity == "info"
    malware, = generate(findings[MALWARE], ctx)
    assert malware.source == "virustotal"
    assert malware.raw["indicator_category"] == "malware"
    assert malware.raw["value"] == TARGET


@pytest.mark.parametrize("provenance", ["legacy", "unavailable"])
def test_unattributed_indicator_never_inherits_a_provider(provenance):
    findings, ctx = case(
        ProviderResult("openphish", M, phishing_indicators=[TARGET]),
        provenance=provenance,
    )
    item, = generate(findings[PHISH], ctx)
    assert item.source == COLLECTION
    assert item.raw["value"] == TARGET
    assert item.raw["indicator_category"] == "phishing"
    assert "openphish" not in item.model_dump_json().lower()
    assert not item.raw.get("value_type")


def test_partial_provenance_keeps_only_verified_ownership():
    findings, ctx = case(
        urlhaus(U),
        ProviderResult("openphish", U, malware_indicators=["unmapped"]),
    )
    assert ctx.evidence_context.provenance_status == "partial"
    items = generate(findings[MALWARE], ctx)
    assert [(e.source, e.raw["value"]) for e in items] == [("urlhaus", TARGET)]
    context = generate(findings[CONTEXT], ctx)
    assert [e.source for e in context] == [COLLECTION]
    items += context
    assert all("unmapped" not in e.model_dump_json() for e in items)
    assert all("openphish" not in e.model_dump_json().lower() for e in items)


@pytest.mark.parametrize("unsupported", ["absent", "urlhaus"])
def test_rejects_a_finding_with_an_absent_or_contradictory_provider(unsupported):
    findings, ctx = case(ProviderResult("virustotal", M), ProviderResult("urlhaus", H))
    finding = findings["REP_MALICIOUS_VERDICT"]
    finding.providers.append(unsupported)
    with pytest.raises(ValueError):
        generate(finding, ctx)


@pytest.mark.parametrize("field, replacement", [
    ("sources", ("other",)), ("provider_verdicts", {"virustotal": H}),
    ("phishing_indicators", frozenset({"other"})),
])
def test_rejects_contradictions_between_context_and_verified_evidence(field, replacement):
    findings, ctx = case(ProviderResult("virustotal", M, phishing_indicators=[TARGET]))
    bad = ctx.model_copy(update={field: replacement})
    code = PHISH if field == "phishing_indicators" else "REP_MALICIOUS_VERDICT"
    with pytest.raises(ValueError):
        generate(findings[code], bad)


@pytest.mark.parametrize("count", [9, 10, 11, 23])
def test_limit_counts_distinct_observations_and_summarizes_the_exact_remainder(count):
    values = spellings(count)
    findings, ctx = case(ProviderResult("openphish", U, phishing_indicators=values + values[:2]))
    items = generate(findings[PHISH], ctx)
    assert items == generate(findings[PHISH], ctx)
    expected = values if count <= 10 else values[:9]
    assert [e.raw["value"] for e in items[:len(expected)]] == expected
    assert all(e.source == "openphish" for e in items[:len(expected)])
    assert len(items) == min(10, count)
    if count > 10:
        summary = items[-1]
        assert summary.source == COLLECTION
        assert summary.raw["omitted_count"] == count - 9
        assert str(count - 9) in summary.description
        assert all(v not in summary.model_dump_json() for v in values[9:])


def test_finding_order_does_not_affect_selection_or_share_the_limit():
    values = spellings(14)
    findings, ctx = case(ProviderResult(
        "virustotal", M, phishing_indicators=values, malware_indicators=values,
    ))
    before = ctx.model_dump(), {k: f.model_dump() for k, f in findings.items()}
    first = {k: generate(findings[k], ctx) for k in findings}
    assert first == {k: generate(findings[k], ctx) for k in reversed(findings)}
    assert len(first[PHISH]) == len(first[MALWARE]) == 10
    assert before == (ctx.model_dump(), {k: f.model_dump() for k, f in findings.items()})


def test_description_is_bounded_for_long_unicode_indicators():
    target = TARGET + "/" + "Örnek" * 100
    findings, ctx = case(
        ProviderResult("virustotal", U, phishing_indicators=[target]), target=target,
    )
    item, = generate(findings[PHISH], ctx)
    assert item.source == "virustotal"
    assert len(item.description) <= 300


def snapshot(*results, **options):
    envelope = collection(*results, **options)
    return snapshot_from_record(
        envelope.model_dump(), evidence_context=build_evidence_context(envelope, results),
    )


def baseline(days_ago=1, status="success"):
    return snapshot(
        ProviderResult("openphish", H, blacklist_matches=["old-list"],
                       phishing_indicators=[OLD]),
        urlhaus(H, OLD),
        days_ago=days_ago, status=status,
    )


def compare(*snapshots):
    return case(
        ProviderResult("openphish", M, blacklist_matches=["old-list", "new-list"],
                       phishing_indicators=[OLD, TARGET]),
        urlhaus(H, OLD, TARGET),
        history=snapshots,
    )


@pytest.mark.parametrize("code", [
    CHANGED, "REP_MALICIOUS_RATIO_SPIKE", "REP_NEW_VERDICT_CONFLICT",
])
def test_verdict_anomaly_uses_both_instants_and_the_matching_comparison(code):
    old = baseline()
    findings, ctx = compare(old)
    finding = findings[code]
    items = generate(finding, ctx, history={old.collection_id: old})
    past = [e for e in items if e.source == HISTORY]
    assert past and all(e.observed_at == old.observed_at for e in past)
    assert any(e.observed_at == ctx.observed_at for e in items)
    assert all(e.raw["previous_collection_id"] == str(old.collection_id) for e in past)
    if code == CHANGED:
        assert {e.source for e in items if e.source in ctx.sources} == {"openphish"}
        assert any(e.raw.get("previous_verdict") == H for e in past)
    elif code == "REP_MALICIOUS_RATIO_SPIKE":
        assert any(e.raw.get("previous_ratio") == 0 for e in past)
        assert any(e.raw.get("current_ratio") == 0.5 for e in items)
    else:
        assert any(e.raw.get("previous_conflict") is False for e in past)
        assert any(e.raw.get("current_conflict") is True for e in items)


@pytest.mark.parametrize("code, source, new, existing", [
    ("REP_NEW_BLACKLIST_MATCH", "openphish", "new-list", "old-list"),
    ("REP_NEW_PHISHING_INDICATOR", "openphish", TARGET, OLD),
    ("REP_NEW_MALWARE_INDICATOR", "urlhaus", TARGET, OLD),
])
def test_anomaly_does_not_repeat_preexisting_indicators(code, source, new, existing):
    old = baseline()
    findings, ctx = compare(old)
    items = generate(findings[code], ctx, history={old.collection_id: old})
    assert [(e.source, e.raw["value"]) for e in items if e.source in ctx.sources] == [
        (source, new),
    ]
    assert any(e.source == HISTORY and e.observed_at == old.observed_at for e in items)
    assert all(existing not in e.model_dump_json() for e in items)


def test_each_anomaly_uses_its_own_previous_collection_even_with_reversed_history():
    recent, older = baseline(1, "partial"), baseline(2)
    findings, ctx = compare(recent, older)
    history = {s.collection_id: s for s in (older, recent)}
    for code, expected in [(CHANGED, recent), ("REP_NEW_BLACKLIST_MATCH", older)]:
        finding = findings[code]
        assert finding.basis["previous_collection_id"] == str(expected.collection_id)
        items = generate(finding, ctx, history=history)
        assert items == generate(finding, ctx, history=dict(reversed(history.items())))
        past = [e for e in items if e.source == HISTORY]
        assert past and all(e.observed_at == expected.observed_at for e in past)
        assert all(e.raw["previous_collection_id"] == str(expected.collection_id) for e in past)


@pytest.mark.parametrize("unrelated", [False, True])
def test_missing_snapshot_preserves_safe_summary_without_past_provider_claims(unrelated):
    old, other = baseline(), baseline(3)
    findings, ctx = compare(old)
    history = {other.collection_id: other} if unrelated else None
    items = generate(findings[CHANGED], ctx, history=history)
    summaries = [e for e in items if e.source in {COLLECTION, HISTORY}]
    assert any(e.raw and e.raw.get("previous_collection_id") == str(old.collection_id)
               and e.raw.get("current_collection_id") == str(ctx.collection_id)
               for e in summaries)
    for item in items:
        assert str(other.collection_id) not in item.model_dump_json()
        if item.source in ctx.sources:
            assert item.observed_at == NOW
            assert "previous_verdict" not in (item.raw or {})
        else:
            assert all(p not in item.model_dump_json().lower() for p in ctx.sources)


@pytest.mark.parametrize("conflict, reason", [
    ("entity", "Inconsistent historical snapshot"),
    ("snapshot_id", "Inconsistent historical snapshot"),
    ("future", "Invalid previous observation time"),
    ("previous_time", "Inconsistent historical snapshot"),
    ("current_time", "current_observed_at mismatch"),
    ("current_collection_id", "current_collection_id mismatch"),
    ("previous_verdict", "Previous verdict mismatch"),
])
def test_rejects_inconsistent_history_or_comparison_metadata(conflict, reason):
    old = baseline()
    findings, ctx = compare(old)
    finding = findings[CHANGED]
    key = old.collection_id
    if conflict == "entity":
        old = old.model_copy(update={"entity": "https://different.test/Pay"})
    elif conflict == "snapshot_id":
        old = old.model_copy(update={"collection_id": UUID(int=999)})
    elif conflict == "future":
        future = NOW + timedelta(days=1)
        old = old.model_copy(update={"observed_at": future})
        finding.basis["previous_observed_at"] = future.isoformat()
    elif conflict == "previous_verdict":
        old = old.model_copy(update={"provider_verdicts": {"openphish": M, "urlhaus": H}})
    elif conflict == "current_collection_id":
        finding.basis[conflict] = str(UUID(int=333))
    else:
        field = "previous_observed_at" if conflict == "previous_time" else "current_observed_at"
        finding.basis[field] = (NOW - timedelta(hours=2)).isoformat()
    with pytest.raises(ValueError, match=reason):
        generate(finding, ctx, history={key: old})


@pytest.mark.parametrize("unknown", [False, True])
def test_preexisting_evidence_is_never_trusted_even_for_unknown_codes(unknown):
    findings, ctx = case(ProviderResult("virustotal", M))
    finding = findings["REP_MALICIOUS_VERDICT"]
    if unknown:
        finding.code = "REP_FUTURE_RULE"
    finding.evidence.append(EvidenceItem(
        source="unverified", entity=TARGET, observed_at=NOW, description="stale",
        raw={"provider_response": {"headers": [{"Authorization": "synthetic-only"}]}},
    ))
    before = finding.model_dump()
    items = generate(finding, ctx)
    assert [e.source for e in items] == ([] if unknown else ["virustotal"])
    assert all("synthetic-only" not in e.model_dump_json() for e in items)
    assert finding.model_dump() == before


def test_verified_source_is_also_sanitized_before_publication():
    source = "https://syntheticuser:syntheticpass@feed.test/report?token=hiddenfeed#hiddenpart"
    findings, ctx = case(ProviderResult(source, M))
    item, = generate(findings["REP_MALICIOUS_VERDICT"], ctx)
    assert "feed.test" in item.source
    for marker in ("syntheticuser", "syntheticpass", "hiddenfeed", "hiddenpart"):
        assert marker not in item.model_dump_json().lower()


def test_url_secrets_and_nested_provider_payloads_stay_out_of_evidence():
    url = "https://fakeuser:fakepass@example.test/Pay?ToKeN=hiddenquery#hiddenfragment"
    findings, ctx = case(ProviderResult(
        "openphish", U, phishing_indicators=[url],
        reference="https://ref.test/path?api_key=hiddenref",
    ), target=url)
    finding = findings[PHISH]
    finding.basis["provider_response"] = {"events": [{"password": "hiddenbody"}]}
    before = finding.model_dump(), ctx.model_dump()
    item, = generate(finding, ctx)
    for value in (item.entity, item.raw["value"]):
        parts = urlsplit(value)
        assert parts.netloc == "example.test" and parts.path == "/Pay"
        assert not parts.fragment and "@" not in value
    public = json.dumps(item.model_dump(mode="json")).lower()
    for marker in ("fakeuser", "fakepass", "hiddenquery", "hiddenfragment",
                   "hiddenref", "hiddenbody", "provider_response"):
        assert marker not in public
    assert before == (finding.model_dump(), ctx.model_dump())


@pytest.mark.parametrize("count, omitted", [
    pytest.param(9, 0, id="E01"),
    pytest.param(10, 2, id="E02"),
    pytest.param(12, 4, id="E03"),
])
def test_anomaly_limit_keeps_history(count, omitted):
    old = baseline()
    values = spellings(count)
    assert OLD not in values
    findings, ctx = case(
        ProviderResult("openphish", M, phishing_indicators=values),
        ProviderResult("urlhaus", H), history=[old],
    )
    finding = findings["REP_NEW_PHISHING_INDICATOR"]
    history = {old.collection_id: old}
    items = generate(finding, ctx, history=history)
    assert items == generate(finding, ctx, history=history)
    assert len(items) == 10
    past = [e for e in items if e.source == HISTORY]
    assert len(past) == 1
    assert past[0].severity == "info" and past[0].observed_at == old.observed_at
    assert past[0].raw["previous_collection_id"] == str(old.collection_id)
    assert past[0].raw["current_collection_id"] == str(ctx.collection_id)
    current = [e.raw["value"] for e in items if e.source == "openphish"]
    assert current == values[:count - omitted]
    summaries = [e for e in items if e.source == COLLECTION]
    assert len(summaries) == (1 if omitted else 0)
    if omitted:
        assert summaries[0].raw["omitted_count"] == omitted
        assert str(omitted) in summaries[0].description


NOT_COMPARABLE = "Indicator snapshots are not comparable"


def test_E04_rejects_partial_current_for_blacklist_anomaly():
    old = baseline()
    findings, _ = compare(old)
    _, ctx = case(
        ProviderResult("openphish", M, blacklist_matches=["old-list", "new-list"]),
        ProviderResult("urlhaus", H), status="partial",
    )
    with pytest.raises(ValueError, match=NOT_COMPARABLE):
        generate(findings["REP_NEW_BLACKLIST_MATCH"], ctx, history={old.collection_id: old})


def test_E05_rejects_partial_history_for_phishing_anomaly():
    findings, ctx = compare(baseline())
    old = baseline(status="partial")
    with pytest.raises(ValueError, match=NOT_COMPARABLE):
        generate(findings["REP_NEW_PHISHING_INDICATOR"], ctx, history={old.collection_id: old})


def test_E06_rejects_different_provider_sets_for_malware_anomaly():
    findings, ctx = compare(baseline())
    old = snapshot(ProviderResult("virustotal", H), urlhaus(H, OLD), days_ago=1)
    assert set(old.provider_verdicts) != set(ctx.provider_verdicts)
    with pytest.raises(ValueError, match=NOT_COMPARABLE):
        generate(findings["REP_NEW_MALWARE_INDICATOR"], ctx, history={old.collection_id: old})


def test_E07_rejects_two_empty_provider_sets_for_indicator_anomaly():
    findings, _ = compare(baseline())
    old = snapshot_from_record(collection(days_ago=1).model_dump())
    record = collection().model_dump()
    record["raw_data"]["phishing_indicators"] = [TARGET]
    ctx = build_scoring_context(record)
    assert not old.provider_verdicts and not ctx.provider_verdicts
    with pytest.raises(ValueError, match=NOT_COMPARABLE):
        generate(findings["REP_NEW_PHISHING_INDICATOR"], ctx, history={old.collection_id: old})


def test_E08_verdict_change_allows_partial_history_with_one_common_provider():
    old = snapshot(ProviderResult("openphish", H), status="partial", days_ago=1)
    findings, ctx = compare(old)
    items = generate(findings[CHANGED], ctx, history={old.collection_id: old})
    current, = [e for e in items if e.source != HISTORY]
    past, = [e for e in items if e.source == HISTORY]
    assert current.source == "openphish" and current.raw["verdict"] == M
    assert past.observed_at == old.observed_at and past.raw["previous_verdict"] == H
