"""F01–F10. Kaynağın son çevrimiçi zamanı ile toplama saatini ayır."""

from datetime import datetime, timedelta, timezone

from modules.reputation.anomaly.snapshot import snapshot_from_record
from . import test_reputation_provider_scope as lab

offline = lab.offline


def capture(status, **metadata):
    record, proof = lab.collect(lab.URL, lab.exact(status, **metadata))
    observation, = lab.observations(proof, "malware")
    assert observation.value == lab.URL
    return record, proof, observation


def test_F01_active_exact_observation():
    _, _, obs = capture("online")
    assert lab.field(obs, "activity") == "online"


def test_F02_offline_observation_is_retained_as_history():
    _, _, obs = capture("offline")
    assert lab.field(obs, "activity") == "offline"


def test_F03_missing_status_is_not_online():
    record, proof, obs = capture(None)
    assert lab.field(obs, "activity") == "unknown"
    assert proof.providers[0].verdict != "harmless"
    assert not any(o.value == lab.URL and lab.field(o, "activity") == "online"
                   for o in lab.observations(proof, "malware"))


def test_F04_collection_time_never_fills_missing_last_seen():
    _, proof, obs = capture("offline")
    assert proof.observed_at is not None
    assert lab.field(obs, "last_seen") is None


def test_F05_invalid_time_is_rejected_or_kept_unverified():
    try:
        raw, proof = lab.collect(lab.URL, lab.exact(None, last_online="not-a-date"))
    except ValueError:
        return
    obs, = lab.observations(proof, "malware")
    assert lab.field(obs, "last_seen") is None
    assert not lab.evaluate(raw, proof).included


def test_F06_future_record_cannot_establish_a_current_threat():
    result = lab.run(lab.URL, lab.exact(None, last_online="9998-01-01T00:00:00Z"))
    assert not result.included
    assert result.scores.risk.score is None


def test_F07_source_time_is_normalized_to_utc():
    _, _, obs = capture("offline", last_online="2025-11-10T13:15:00+03:00")
    seen = lab.field(obs, "last_seen")
    assert seen == datetime(2025, 11, 10, 10, 15, tzinfo=timezone.utc)
    assert seen.utcoffset() == timedelta(0)


def test_F08_newer_offline_observation_supersedes_online_history():
    earlier, _ = lab.collect(lab.URL, lab.exact("online"))
    current, proof = lab.collect(lab.URL, lab.exact("offline"))
    earlier["collected_at"] = (proof.observed_at - timedelta(hours=1)).isoformat()
    history = [snapshot_from_record(earlier)]
    result = lab.evaluate(current, proof, history=history)
    assert result.scores.risk.score is None
    assert not result.included
    assert "REP_NEW_MALWARE_INDICATOR" not in result.codes


def test_F09_collecting_an_old_report_does_not_refresh_it():
    record, proof, obs = capture("offline", last_online="2001-01-01T00:00:00Z")
    seen = lab.field(obs, "last_seen")
    assert seen == datetime(2001, 1, 1, tzinfo=timezone.utc)
    assert seen < proof.observed_at
    assert not lab.evaluate(record, proof).included


def test_F10_last_seen_equal_to_collection_time_is_not_future():
    # Tek sınır zaman sırasıdır. Kalibre edilmemiş bir geçerlilik süresi yok.
    from common.envelope import CollectionEnvelope
    from modules.reputation.evidence.builder import build_evidence_context
    from modules.reputation.targets import parse_target

    instant = "2026-01-01T00:00:00Z"
    item = lab.exact("online", last_online=instant).lookup(parse_target(lab.URL))
    record = CollectionEnvelope(
        module="reputation", target=lab.URL, assessment_id=str(lab.ASSESSMENT),
        collection_id="c0000000-0000-4000-8000-000000000010", collected_at=instant,
        sources=[item.provider], collection_status="success",
        raw_data={"indicators": [item.indicator()], "malware_indicators": item.malware_indicators,
                  "blacklist_matches": item.blacklist_matches, "phishing_indicators": []},
    )
    proof = build_evidence_context(record, [item])
    obs, = lab.observations(proof, "malware")
    assert lab.field(obs, "last_seen") == proof.observed_at
    assert lab.evaluate(record.model_dump(), proof).scores.risk.score > 0
