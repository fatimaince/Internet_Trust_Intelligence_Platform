"""R01–R08. Yetersiz veri, değerlendirilebilir sıfır ve doğrudan tehdit."""

from modules.reputation import collector
from modules.reputation.providers import ProviderError
from modules.reputation.scoring.config import RiskWeights
from . import test_reputation_provider_scope as lab

offline = lab.offline


def test_R01_context_only_is_unknown_risk():
    result = lab.run(lab.URL, lab.otx(lab.pulse()))
    assert result.scores.risk.score is None
    assert not result.included


def test_R02_direct_harmless_with_hosted_content_is_assessable_zero():
    result = lab.run(lab.HOST, lab.vt(harmless=40), lab.host_feed(lab.row()))
    assert result.scores.risk.score == 0
    assert not result.included


def test_R03_only_offline_history_is_not_zero_or_active_risk():
    result = lab.run(lab.URL, lab.exact("offline"))
    assert result.scores.risk.score is None
    assert not result.included


def test_R04_exact_active_malware_preserves_existing_weights():
    result = lab.run(lab.URL, lab.exact())
    assert RiskWeights().model_dump() == {
        "multiple_malicious": 85, "malicious_verdict": 65, "malware": 65,
        "phishing": 60, "suspicious": 35, "blacklist": 30,
    }
    assert result.scores.risk.score == RiskWeights().malware
    assert len(result.included) == 1


def test_R05_harmless_cannot_cancel_a_direct_malicious_url():
    direct = lab.run(lab.URL, lab.exact())
    conflict = lab.run(lab.URL, lab.exact(), lab.vt(harmless=20))
    assert "REP_VERDICT_CONFLICT" in conflict.codes
    assert direct.scores.risk.score == conflict.scores.risk.score > 0
    assert all(c.code != "REP_VERDICT_CONFLICT" for c in conflict.included)


def test_R06_unknown_verdict_still_allows_a_verified_exact_indicator():
    empty = lab.run(lab.URL, lab.stub("openphish"), lab.vt())
    # Sağlayıcının doğrudan URL gözlemi var, özet kararı yok.
    direct = lab.run(lab.URL, lab.stub("openphish", phishing_indicators=[lab.URL]), lab.vt())
    for case in (empty, direct):
        assert set(case.context.provider_verdicts.values()) == {"unknown"}
        assert case.evidence.provenance_status == "complete"
    assert empty.scores.risk.score is None and not empty.included
    assert direct.scores.risk.score == RiskWeights().phishing
    assert [c.code for c in direct.included] == ["REP_PHISHING_DETECTED"]


def test_R07_failed_collection_keeps_null_risk_and_zero_confidence():
    failed = lab.stub("virustotal")
    failed.lookup.side_effect = ProviderError("synthetic failure")
    record, proof = collector.collect_with_evidence(lab.URL, str(lab.ASSESSMENT), [failed])
    assert record["collection_status"] == "failed"
    result = lab.evaluate(record, proof, expected=("virustotal",))
    assert result.scores.risk.score is None and not result.included
    assert result.scores.confidence.score == 0


def test_R08_one_to_fifty_hosted_urls_cannot_raise_domain_risk():
    rows = [lab.row(f"https://{lab.HOST}/account-{i}/download") for i in range(50)]
    one = lab.run(lab.HOST, lab.host_feed(rows[0]), lab.vt(harmless=12))
    many = lab.run(lab.HOST, lab.host_feed(*rows), lab.vt(harmless=12))
    assert one.scores.risk.score == many.scores.risk.score == 0
    assert not one.included and not many.included
