"""Q01–Q08. Güven, kapsamı doğrulanmış ve karşılaştırılabilir kaynak desteği."""

from unittest.mock import Mock

from modules.reputation.scoring.confidence import calculate_confidence
from modules.reputation.scoring.config import ConfidenceWeights, ScoringConfig
from modules.reputation.scoring.engine import score_reputation
from . import test_reputation_provider_scope as lab

offline = lab.offline


def component(result, name):
    return next(c for c in result.scores.confidence.components if c.name == name)


def test_Q01_context_only_cannot_equal_three_direct_confirmations():
    contextual = lab.run(lab.HOST, lab.host_feed(lab.row()), lab.phish(lab.URL), lab.otx(lab.pulse()))
    direct = lab.run(lab.URL, lab.exact(), lab.phish(lab.URL), lab.vt(malicious=5))
    assert contextual.scores.confidence.score < direct.scores.confidence.score
    assert component(contextual, "verdict_coverage").value == 0


def test_Q02_all_suspicious_cannot_yield_maximum_confidence():
    providers = [lab.stub(name, "suspicious") for name in ("virustotal", "urlhaus", "alienvault_otx")]
    result = lab.run(lab.URL, *providers)
    assert result.scores.confidence.score < 100


def test_Q03_conflict_reduces_confidence_at_equal_direct_coverage():
    agreed = lab.run(lab.URL, lab.exact(), lab.vt(malicious=5))
    disputed = lab.run(lab.URL, lab.exact(), lab.vt(harmless=5))
    assert component(agreed, "provider_coverage").value == component(disputed, "provider_coverage").value
    assert disputed.scores.confidence.score < agreed.scores.confidence.score
    assert component(disputed, "verdict_consistency").value < component(agreed, "verdict_consistency").value


def test_Q04_hosted_content_does_not_dispute_domain_verdict():
    result = lab.run(lab.HOST, lab.vt(harmless=5), lab.host_feed(lab.row()))
    assert "REP_VERDICT_CONFLICT" not in result.codes
    assert component(result, "verdict_consistency").value is None


def test_Q05_unknown_source_is_coverage_not_independent_confirmation():
    alone = lab.run(lab.URL, lab.exact())
    extra = lab.run(lab.URL, lab.exact(), lab.vt())
    assert component(extra, "provider_diversity").value == component(alone, "provider_diversity").value
    assert extra.scores.confidence.score <= alone.scores.confidence.score


def test_Q06_complete_provenance_does_not_certify_scope():
    indirect = lab.run(lab.HOST, lab.host_feed(lab.row()), lab.phish(lab.URL))
    direct = lab.run(lab.URL, lab.exact(), lab.phish(lab.URL))
    assert indirect.evidence.provenance_status == direct.evidence.provenance_status == "complete"
    assert indirect.scores.confidence.score < direct.scores.confidence.score
    assert component(indirect, "provider_diversity").value < component(direct, "provider_diversity").value


def test_Q07_confidence_does_not_consult_risk_weights():
    result = lab.run(lab.URL, lab.exact(), lab.vt(harmless=20))
    # Ağırlıkları değiştirmeden, risk ayarlarına erişilemeyen bir görünüm kullan.
    config = Mock(spec_set=["confidence_weights"], confidence_weights=ConfidenceWeights())
    assert calculate_confidence(result.context, config=config) == result.scores.confidence


def test_Q08_confidence_weights_cannot_affect_risk():
    result = lab.run(lab.URL, lab.exact(), lab.vt(harmless=20))
    config = ScoringConfig(confidence_weights=ConfidenceWeights(
        provider_coverage=0, verdict_coverage=0, verdict_consistency=100,
        evidence_provenance=0, provider_diversity=0,
    ))
    alternate = score_reputation(result.analysis, result.context, config=config)
    assert alternate.confidence != result.scores.confidence
    assert alternate.risk == result.scores.risk
