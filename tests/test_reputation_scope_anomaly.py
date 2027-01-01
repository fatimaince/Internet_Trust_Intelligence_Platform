"""A01–A05. Geçmiş karşılaştırmasında hedef, kapsam ve kaynak uyumu."""

from datetime import timedelta

from modules.reputation.anomaly.detector import evaluate_reputation_anomalies
from modules.reputation.anomaly.snapshot import ReputationSnapshot, snapshot_from_record
from . import test_reputation_provider_scope as lab

offline = lab.offline


def snapshots(target, before, after):
    previous, _ = lab.collect(target, *before)
    current, proof = lab.collect(target, *after)
    previous["collected_at"] = (proof.observed_at - timedelta(hours=1)).isoformat()
    return snapshot_from_record(previous), snapshot_from_record(current)


def compare(previous, current):
    findings, evaluated = evaluate_reputation_anomalies(current, [previous])
    return {f.code for f in findings}, set(evaluated)


def test_A01_new_hosted_url_is_not_a_domain_malware_anomaly():
    previous, current = snapshots(
        lab.HOST, [lab.host_feed(lab.row())],
        [lab.host_feed(lab.row(), lab.row(lab.OTHER))],
    )
    codes, _ = compare(previous, current)
    assert "REP_NEW_MALWARE_INDICATOR" not in codes


def test_A02_new_campaign_title_is_not_new_phishing_at_target():
    previous, current = snapshots(
        lab.URL, [lab.otx(lab.pulse("Campaign A"))],
        [lab.otx(lab.pulse("Campaign A"), lab.pulse("Campaign B"))],
    )
    codes, _ = compare(previous, current)
    assert "REP_NEW_PHISHING_INDICATOR" not in codes


def test_A03_new_exact_ioc_still_triggers_anomaly():
    previous, current = snapshots(lab.URL, [lab.phish(lab.OTHER)], [lab.phish(lab.URL)])
    codes, evaluated = compare(previous, current)
    assert "REP_NEW_PHISHING_INDICATOR" in codes & evaluated


def test_A04_legacy_and_scoped_snapshots_do_not_create_false_deltas():
    previous, current = snapshots(lab.URL, [lab.phish(lab.OTHER)], [lab.phish(lab.URL)])
    version = lab.field(current, "scope_version")
    assert version is not None, "Yeni snapshot kapsam sürümünü belirtmeli"
    legacy = previous.model_dump(exclude={"scope_version"})
    restored = ReputationSnapshot.model_validate(legacy)
    assert restored.scope_version != version
    codes, evaluated = compare(restored, current)
    assert "REP_NEW_PHISHING_INDICATOR" not in codes | evaluated


def test_A05_different_provider_sets_skip_indicator_deltas():
    previous, current = snapshots(
        lab.URL, [lab.vt(harmless=10)], [lab.vt(harmless=10), lab.phish(lab.URL)],
    )
    codes, evaluated = compare(previous, current)
    assert not {"REP_NEW_PHISHING_INDICATOR", "REP_NEW_BLACKLIST_MATCH"} & (codes | evaluated)
