"""C01–C12. Bir olayın farklı etiketleri, doğrulamalar ve bağımsız gözlemler."""

from datetime import timedelta

from modules.reputation.anomaly.snapshot import snapshot_from_record
from modules.reputation.providers import AbuseIPDBProvider
from modules.reputation.scoring.config import RiskWeights
from modules.reputation.scoring.engine import score_reputation
from . import test_reputation_provider_scope as lab

offline = lab.offline


def assert_one_event(result):
    assert len(result.included) == 1
    winner, = result.included
    assert winner.points > 0
    assert result.scores.risk.score == winner.points


def test_C01_verdict_and_malware_share_one_event():
    result = lab.run(lab.URL, lab.vt(malicious=4))
    assert {"REP_MALICIOUS_VERDICT", "REP_MALWARE_DETECTED"} <= result.codes
    assert_one_event(result)
    assert result.scores.risk.score == RiskWeights().malicious_verdict


def test_C02_blacklist_phishing_and_verdict_share_one_event():
    result = lab.run(lab.URL, lab.phish(lab.URL))
    assert {"REP_MALICIOUS_VERDICT", "REP_PHISHING_DETECTED", "REP_BLACKLIST_MATCH"} <= result.codes
    assert_one_event(result)
    assert len({c.group for c in result.scores.risk.contributions if c.points}) == 1


def test_C03_suspicion_title_and_families_are_not_three_events():
    result = lab.run(lab.URL, lab.otx(lab.pulse(families=["X", "Y"])))
    assert result.evidence.providers[0].observations
    assert not result.included
    assert result.scores.risk.score is None


def test_C04_host_verdict_cannot_borrow_a_second_child_url():
    result = lab.run(lab.HOST, lab.host_feed(lab.row(), lab.row(lab.OTHER)))
    assert len(lab.observations(result.evidence, "malware")) == 2
    assert not result.included


def test_C05_cross_provider_confirmation_increases_confidence_once_per_event():
    # Sabit iki kaynak. İkinci sağlayıcı önce sonuçsuz, sonra aynı URL'yi doğruluyor.
    single = lab.run(lab.URL, lab.phish(lab.URL), lab.vt())
    confirmed = lab.run(lab.URL, lab.phish(lab.URL), lab.vt(malicious=4))
    assert_one_event(single)
    assert_one_event(confirmed)
    assert confirmed.scores.confidence.score > single.scores.confidence.score
    assert {p.provider for p in confirmed.evidence.providers if p.verdict == "malicious"} == {
        "virustotal", "openphish",
    }


def test_C06_duplicate_provider_rows_do_not_multiply_points():
    single = lab.run(lab.URL, lab.phish(lab.URL))
    repeated = lab.run(lab.URL, lab.phish(lab.URL, lab.URL, lab.URL))
    assert_one_event(single)
    assert single.scores.risk == repeated.scores.risk
    assert single.scores.confidence == repeated.scores.confidence


def test_C07_distinct_ip_abuse_and_malware_evidence_survive():
    # İki farklı doğrudan olay. IP hakkındaki kötüye kullanım raporu ile
    # aynı IP'ye ilişkin bağımsız malware gözlemi farklı kaynak ve türlerden.
    abuse = lab.adapter(AbuseIPDBProvider, {"data": {
        "abuseConfidenceScore": 90, "totalReports": 7,
    }})
    malware = lab.stub("virustotal", "unknown", malware_indicators=[lab.IP])
    result = lab.run(lab.IP, abuse, malware)
    assert {c.code for c in result.included} == {"REP_MALICIOUS_VERDICT", "REP_MALWARE_DETECTED"}
    assert len({c.group for c in result.included}) == 2
    assert result.scores.risk.score > max(c.points for c in result.included)


def test_C08_reversing_findings_preserves_groups_and_scores():
    result = lab.run(lab.URL, lab.exact(), lab.phish(lab.URL))
    assert_one_event(result)
    reversed_analysis = result.analysis.model_copy(update={
        "findings": list(reversed(result.analysis.findings)),
    })
    assert score_reputation(reversed_analysis, result.context) == result.scores


def test_C09_reversing_providers_preserves_groups_and_confidence():
    first = lab.run(lab.URL, lab.exact(), lab.phish(lab.URL))
    second = lab.run(lab.URL, lab.phish(lab.URL), lab.exact())
    assert_one_event(first)
    assert first.scores.risk == second.scores.risk
    assert first.scores.confidence == second.scores.confidence


def test_C10_partial_provenance_cannot_invent_second_event():
    record, proof = lab.collect(lab.URL, lab.phish(lab.URL))
    record["raw_data"]["malware_indicators"].append(lab.OTHER)
    result = lab.evaluate(record, proof)
    assert result.context.evidence_context.provenance_status == "partial"
    assert_one_event(result)
    assert result.included[0].code != "REP_MALWARE_DETECTED"


def test_C11_legacy_fallback_cannot_promote_a_hosted_url():
    record, _ = lab.collect(lab.HOST, lab.stub("urlhaus", malware_indicators=[lab.URL]))
    result = lab.evaluate(record, None)
    assert result.context.evidence_context is None
    assert not result.included
    assert result.scores.risk.score is None


def test_C12_same_event_anomaly_is_not_a_second_vote():
    earlier, _ = lab.collect(lab.URL, lab.phish(lab.OTHER))
    record, proof = lab.collect(lab.URL, lab.phish(lab.URL))
    earlier["collected_at"] = (proof.observed_at - timedelta(hours=1)).isoformat()
    before = lab.evaluate(record, proof)
    after = lab.evaluate(record, proof, history=[snapshot_from_record(earlier)])
    assert "REP_NEW_PHISHING_INDICATOR" in after.codes
    assert_one_event(after)
    assert after.scores.risk.score == before.scores.risk.score
    assert after.included == before.included
