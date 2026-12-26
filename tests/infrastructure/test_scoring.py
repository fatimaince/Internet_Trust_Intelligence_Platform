import json
from dataclasses import replace
from datetime import timedelta

from app.database.repositories import AnalysisRepository
from app.database.score_store import save_scores
from modules.infrastructure.analyzers.config import AnalyzerConfig
from modules.infrastructure.analyzers.engine import analyze
from modules.infrastructure.anomaly.snapshot import snapshot_from_cleaned
from modules.infrastructure.features.extractor import extract_features
from modules.infrastructure.models import CleanAsn, CollectionIssue, DataQuality
from modules.infrastructure.scoring.config import CONFIDENCE_COMPONENTS, ScoreConfig
from modules.infrastructure.scoring.engine import score_infrastructure
from modules.infrastructure.scoring.risk import risk_level
from tests.fakes import FakeClient
from tests.infrastructure import test_anomaly as TA
from tests.infrastructure.test_analyzer import AT, coll, ip, ok


def pipeline(c, history=None, acfg=None, scfg=None):
    feats = extract_features(c)
    an = analyze(c, feats, acfg, history=history)
    return score_infrastructure(c, feats, an, scfg), an


def healthy():
    return coll([ip("104.16.132.229"), ip("2606:4700::6810:84e5")],
                [ok("104.16.132.229"), ok("2606:4700::6810:84e5", prefix="2606:4700::/32", alloc="2017-02-01")])


def prev_snapshot(c, days=1):
    return snapshot_from_cleaned(replace(c, collected_at=c.collected_at - timedelta(days=days)), "PREV")


def private_only():
    return coll([ip("10.0.0.5", "private")], [CleanAsn("10.0.0.5", "not_found", AT, missing_fields=["asn"])])


# ----------------------------------------------------------------- Risk
def test_clean_infrastructure_zero_risk_full_confidence_with_baseline():
    c = healthy()
    s, an = pipeline(c, history=[prev_snapshot(c)])
    assert (s.risk.score, s.risk.level, s.risk.assessment_status) == (0.0, "low", "assessed")
    assert (s.confidence.score, s.confidence.level) == (100.0, "high")


def test_info_and_data_quality_findings_never_add_risk():
    c = coll([ip("8.8.8.8")], [CleanAsn("8.8.8.8", "error", AT, error_message="t", missing_fields=["asn"])])
    s, an = pipeline(c)
    assert {f.code for f in an.findings} >= {"ASN_LOOKUP_FAILED"} and s.risk.score == 0.0


def test_single_low_indicator_is_10():
    s, _ = pipeline(private_only())
    assert s.risk.score == 10.0 and s.risk.level == "low" and s.risk.assessment_status == "assessed"
    c = s.risk.contributions[0]
    assert (c.code, c.points, c.marginal, c.counted) == ("NON_GLOBAL_IP_IN_PUBLIC_DNS", 10.0, 10.0, True)


def test_independent_lows_combine_with_diminishing_returns():
    c = coll([ip("1.1.1.1"), ip("9.9.9.9")],
             [ok("1.1.1.1", asn=64512, prefix="1.1.1.0/24", asn_class="private", flags=["asn_private"]),
              ok("9.9.9.9", asn=19281, prefix="149.112.0.0/16", flags=["ip_outside_prefix"])])
    s, an = pipeline(c)
    assert s.risk.score == 19.0                                     # 100*(1-0.9*0.9)
    assert round(sum(x.marginal for x in s.risk.contributions), 1) == 19.0
    many = ScoreConfig(severity_points={"info": 0, "low": 30, "medium": 25, "high": 45, "critical": 70})
    s2, _ = pipeline(c, scfg=many)
    assert s2.risk.score == 51.0 and s2.risk.score < 60.0           # 60 değil: doğrusal toplanmaz


def test_anomaly_multiplier_and_correlation_group():
    base = TA.hist(TA.snap_cleaned({"1.1.1.1": 13335}))
    s, _ = pipeline(TA.cur({"8.8.8.8": 15169}), history=base)
    assert s.risk.score == 7.5 and [x.code for x in s.risk.contributions] == ["ASN_SET_REPLACED"]
    # NON_GLOBAL (indicator 10) + NEWLY_APPEARED (anomaly 7.5): aynı kanıt -> yalnızca 10 sayılır
    s, an = pipeline(TA.cur({"10.0.0.5": 13335}, cats={"10.0.0.5": "private"}), history=base)
    by = {x.code: x for x in s.risk.contributions}
    assert by["NON_GLOBAL_IP_IN_PUBLIC_DNS"].counted and not by["NON_GLOBAL_IP_NEWLY_APPEARED"].counted
    assert "aynı kanıtı paylaşıyor" in by["NON_GLOBAL_IP_NEWLY_APPEARED"].note
    assert s.risk.score == 10.0 and by["NON_GLOBAL_IP_NEWLY_APPEARED"].marginal == 0.0


def test_level_boundaries_and_overrides():
    b = (25, 50, 75)
    assert [risk_level(x, b) for x in (0, 24.99, 25, 49.99, 50, 74.99, 75, 100)] == [
        "low", "low", "medium", "medium", "high", "high", "critical", "critical"]
    # tek bir bulgu tek başına en üst banda ulaşmaz: medium=25, high=45, critical=70 puan
    for sev, level in (("medium", "medium"), ("high", "medium"), ("critical", "high")):
        s, _ = pipeline(private_only(), acfg=AnalyzerConfig(severity_overrides={"NON_GLOBAL_IP_IN_PUBLIC_DNS": sev}))
        assert s.risk.level == level, sev
    s, _ = pipeline(private_only(), scfg=ScoreConfig(rule_weights={"NON_GLOBAL_IP_IN_PUBLIC_DNS": 2.0}))
    assert s.risk.score == 20.0
    s, _ = pipeline(private_only(), scfg=ScoreConfig(rule_weights={"NON_GLOBAL_IP_IN_PUBLIC_DNS": 0}))
    assert s.risk.score == 0.0


def test_not_assessable_has_no_risk_score_not_zero():
    s, an = pipeline(coll([], [], status="nxdomain"))
    assert s.risk.score is None and s.risk.level == "not_assessed" and s.risk.assessment_status == "not_assessable"
    assert s.confidence.score <= 20 and s.confidence.caps_applied == ["not_assessable"]
    assert "güvenli" in s.risk.notes[0]


def test_partial_assessment_caps_confidence_and_does_not_raise_risk():
    ok_c = healthy()
    bad = coll([ip("8.8.8.8")], [CleanAsn("8.8.8.8", "error", AT, error_message="t", missing_fields=["asn"])])
    s_ok, _ = pipeline(ok_c)
    s_bad, _ = pipeline(bad)
    assert s_bad.risk.assessment_status == "partial" and s_bad.risk.score == 0.0
    assert s_bad.risk.score <= s_ok.risk.score + 0                 # eksik veri riski artırmadı
    assert s_bad.confidence.score == 50.0 and s_bad.confidence.caps_applied == ["partial"]
    assert s_bad.confidence.uncapped_score > 50 and s_bad.confidence.level == "medium"
    assert any("kısmi" in n for n in s_bad.risk.notes)


# ----------------------------------------------------------------- Confidence
def test_temporal_context_states():
    c = healthy()
    assert pipeline(c)[0].confidence.score == 100.0                              # istenmedi: bileşen dışı
    miss = pipeline(c, history=[])[0].confidence
    assert miss.score == 89.5                                                    # 100 - 15*(1-0.3)
    comp = {x.name: x for x in miss.components}["temporal_context"]
    assert comp.value == 0.3 and comp.points == 4.5
    assert pipeline(c, history=[prev_snapshot(c)])[0].confidence.score == 100.0


def test_components_complete_and_sum_to_score():
    s, _ = pipeline(healthy(), history=[])
    comps = s.confidence.components
    assert [x.name for x in comps] == list(CONFIDENCE_COMPONENTS)
    assert round(sum(x.effective_weight for x in comps), 1) == 100.0
    assert round(sum(x.points for x in comps), 1) == s.confidence.uncapped_score


def test_all_non_global_ips_asn_components_not_applicable():
    s, _ = pipeline(private_only())
    by = {x.name: x for x in s.confidence.components}
    assert by["asn_coverage"].value is None and by["metadata_completeness"].value is None
    assert by["asn_coverage"].effective_weight == 0.0 and s.confidence.score == 100.0
    assert s.risk.assessment_status == "assessed"


def test_integrity_penalizes_inconsistencies():
    c = coll([ip("1.1.1.1"), ip("9.9.9.9")],
             [ok("1.1.1.1", prefix="1.1.1.0/24"), ok("9.9.9.9", asn=19281, prefix="149.112.0.0/16", flags=["ip_outside_prefix"])])
    by = {x.name: x for x in pipeline(c)[0].confidence.components}
    assert by["data_integrity"].value == 0.5


def test_metadata_completeness_and_asn_coverage():
    c = coll([ip("1.1.1.1"), ip("8.8.8.8")],
             [ok("1.1.1.1", prefix="1.1.1.0/24", as_name=None, missing_fields=["as_name"]),
              CleanAsn("8.8.8.8", "error", AT, error_message="t", missing_fields=["asn"])])
    by = {x.name: x for x in pipeline(c)[0].confidence.components}
    assert by["asn_coverage"].value == 0.5 and by["metadata_completeness"].value == 0.0


def test_collection_completeness_truncated_and_partial_dns_failure():
    c = healthy()
    c.issues = [CollectionIssue("collection", "example.com", "ip_limit_exceeded", "x")]
    assert {x.name: x for x in pipeline(c)[0].confidence.components}["collection_completeness"].value == 0.5
    c2 = healthy()
    c2.issues = [CollectionIssue("collection", "example.com", "timeout", "AAAA: t")]
    assert {x.name: x for x in pipeline(c2)[0].confidence.components}["collection_completeness"].value == 0.6


def test_dns_status_values():
    for status, v in (("no_addresses", 0.4), ("error", 0.0), ("nxdomain", 0.3)):
        s, _ = pipeline(coll([], [], status=status))
        assert {x.name: x for x in s.confidence.components}["dns_resolution"].value == v


# ----------------------------------------------------------------- Bağımsızlık ve genel
def test_risk_and_confidence_are_independent():
    c = private_only()
    base, _ = pipeline(c)
    higher_risk, _ = pipeline(c, acfg=AnalyzerConfig(severity_overrides={"NON_GLOBAL_IP_IN_PUBLIC_DNS": "high"}))
    assert higher_risk.risk.score != base.risk.score and higher_risk.confidence.score == base.confidence.score
    h = healthy()
    low_quality = replace(h, issues=[CollectionIssue("collection", "example.com", "timeout", "AAAA: t")])
    a, _ = pipeline(h)
    b, _ = pipeline(low_quality)
    assert a.risk.score == b.risk.score and b.confidence.score < a.confidence.score


def test_invalid_config_rejected():
    bad = [dict(severity_points={"info": 0}), dict(risk_level_bounds=(50, 25, 75)), dict(confidence_level_bounds=(40,)),
           dict(confidence_weights={"dns_resolution": 100}), dict(baseline_missing_value=2),
           dict(category_multipliers={"indicator": -1}), dict(rule_weights={"X": -1}), dict(confidence_caps={"partial": 150})]
    for kw in bad:
        try:
            ScoreConfig(**kw); raised = False
        except ValueError:
            raised = True
        assert raised, kw


def test_scores_stay_within_0_100_and_deterministic_json():
    s1, _ = pipeline(private_only())
    s2, _ = pipeline(private_only())
    assert s1.to_dict() == s2.to_dict()
    json.dumps(s1.to_dict())
    extreme = ScoreConfig(severity_points={"info": 0, "low": 100, "medium": 100, "high": 100, "critical": 100})
    s3, _ = pipeline(private_only(), scfg=extreme)
    assert 0 <= s3.risk.score <= 100 and 0 <= s3.confidence.score <= 100
    assert "bağımsız" in s1.summary


def test_save_scores_separate_columns_and_breakdown():
    cl = FakeClient(["analyses"])
    a = AnalysisRepository(cl).create("example.com")
    s, _ = pipeline(private_only())
    save_scores(cl, a["id"], s)
    row = AnalysisRepository(cl).get(a["id"])
    assert (row["risk_score"], row["risk_level"], row["confidence_score"], row["confidence_level"]) == (10.0, "low", 100.0, "high")
    assert row["assessment_status"] == "assessed" and row["score_model_version"] == "1.0"
    assert row["score_breakdown"]["risk"]["contributions"][0]["code"] == "NON_GLOBAL_IP_IN_PUBLIC_DNS"
    assert len(row["score_breakdown"]["confidence"]["components"]) == 6
    na, _ = pipeline(coll([], [], status="nxdomain"))
    a2 = AnalysisRepository(cl).create("yok.example")
    save_scores(cl, a2["id"], na)
    r2 = AnalysisRepository(cl).get(a2["id"])
    assert r2["risk_score"] is None and r2["risk_level"] == "not_assessed" and r2["assessment_status"] == "not_assessable"
