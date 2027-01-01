"""I01–I09 ve REG01–REG04. Çevrimdışı servis ve dışa aktarılan sonuç sözleşmesi."""

from copy import deepcopy
from uuid import UUID
from unittest.mock import Mock

from app.schemas.integration import ModuleResult
from app.schemas.reputation import ReputationAnalyzeResponse
from common.envelope import CollectionEnvelope
from modules.reputation.integration import to_reputation_module_result
from modules.reputation.scoring.engine import score_reputation
from . import test_reputation_provider_scope as lab

offline = lab.offline
DIRECT_CODES = {
    "REP_MALICIOUS_VERDICT", "REP_MULTIPLE_MALICIOUS", "REP_SUSPICIOUS_VERDICT",
    "REP_MALWARE_DETECTED", "REP_PHISHING_DETECTED", "REP_BLACKLIST_MATCH",
}


def analyze(target, *providers):
    from app.services.reputation_analysis import run_reputation_analysis

    response = run_reputation_analysis(target, assessment_id=lab.ASSESSMENT, providers=list(providers))
    assert response.collection_status == "success"
    return response


def contributions(result):
    return [
        e.raw["risk_contribution"]
        for f in result.findings for e in f.evidence
        if e.raw and "risk_contribution" in e.raw
    ]


def assert_context(result, source):
    codes = {f.code for f in result.findings}
    assert not codes & (DIRECT_CODES | {"REP_VERDICT_CONFLICT"})
    assert any(f.severity == "info" and f.rationale.strip()
               and any(e.source == source and e.description.strip() for e in f.evidence)
               for f in result.findings), f"{source} ilişkisi açıklanmalı"
    assert not any(c["included"] for c in contributions(result))


def test_I01_supplied_assessment_id_is_preserved():
    response = analyze(lab.HOST, lab.vt(harmless=12))
    assert response.assessment_id == lab.ASSESSMENT
    assert response.collection_id != response.assessment_id


def test_I02_original_collection_id_and_time_reach_response(monkeypatch):
    from app.services import reputation_analysis as service

    record, evidence = lab.collect(lab.URL, lab.exact())
    collect = Mock(return_value=(record, evidence))
    monkeypatch.setattr(service, "collect_with_evidence", collect)
    response = analyze(lab.URL, lab.exact())
    collect.assert_called_once()
    assert response.collection_id == UUID(record["collection_id"]) == evidence.collection_id
    assert response.collected_at == evidence.observed_at
    items = [e for f in response.module_result.findings for e in f.evidence]
    assert items and all(e.observed_at == response.collected_at for e in items)


def test_I03_only_one_lookup_per_applicable_provider():
    providers = [lab.vt(harmless=6), lab.host_feed(lab.row()), lab.otx(lab.pulse()), lab.phish(lab.URL)]
    for provider in providers:
        provider.lookup = Mock(wraps=provider.lookup)
    analyze(lab.HOST, *providers)
    for provider in providers:
        provider.lookup.assert_called_once()
        provider.session.request.assert_called_once()


def test_I04_common_envelope_stays_free_of_internal_evidence_fields():
    record, _ = lab.collect(lab.HOST, lab.host_feed(lab.row(), lab.row(lab.OTHER, "offline")))
    assert record["schema_version"] == "1.0"
    assert set(record) == set(CollectionEnvelope.model_fields)
    raw = record["raw_data"]
    assert set(raw) == {"indicators", "blacklist_matches", "phishing_indicators", "malware_indicators"}
    indicator, = raw["indicators"]
    assert set(indicator) == {"provider", "verdict", "threat_type", "reference"}
    assert CollectionEnvelope.model_validate(record).model_dump() == record


def test_I05_public_module_result_and_response_round_trip():
    response = analyze(lab.URL, lab.exact())
    result = response.module_result
    assert result.module == "reputation"
    assert result.risk_score > 0 and 0 <= result.confidence_score <= 100
    assert set(result.model_dump()) == {
        "module", "entity", "risk_score", "confidence_score", "findings", "analyzed_at",
    }
    assert response.persistence_status == "not_attempted"
    assert response.score_model_version.strip()
    assert ModuleResult.model_validate_json(result.model_dump_json()) == result
    assert ReputationAnalyzeResponse.model_validate_json(response.model_dump_json()) == response


def test_I06_hosted_content_gets_an_explanatory_information_finding():
    result = analyze(lab.HOST, lab.host_feed(lab.row())).module_result
    assert_context(result, "urlhaus")


def test_I07_sensitive_synthetic_url_parts_are_never_published():
    target = f"https://{lab.HOST}/Download?item=SYNTHETIC_QUERY#SYNTHETIC_FRAGMENT"
    clean = target.partition("#")[0]
    response = analyze(target, lab.phish(clean))
    assert response.module_result.risk_score > 0
    assert response.module_result.findings
    payload = response.model_dump_json()
    assert "SYNTHETIC_QUERY" not in payload
    assert "SYNTHETIC_FRAGMENT" not in payload


def test_I08_first_evidence_carries_the_matching_contribution():
    result = analyze(lab.URL, lab.phish(lab.URL)).module_result
    rows = []
    for finding in result.findings:
        if finding.code not in DIRECT_CODES:
            continue
        row = finding.evidence[0].raw["risk_contribution"]
        assert set(row) == {"code", "group", "points", "included"}
        assert row["code"] == finding.code and isinstance(row["included"], bool)
        rows.append(row)
    assert len(rows) >= 2
    assert sum(r["included"] for r in rows) == 1
    assert {r["included"] for r in rows} == {True, False}


def test_I09_replay_and_conversion_do_not_mutate_inputs():
    record, proof = lab.collect(lab.URL, lab.exact(), lab.otx(lab.pulse()))
    original = deepcopy(record), proof.model_dump()
    run = lab.evaluate(record, proof)
    inputs = (run.analysis, run.context, run.scores)
    before = [obj.model_dump() for obj in inputs]
    first = to_reputation_module_result(*inputs)
    assert score_reputation(run.analysis, run.context) == run.scores
    assert to_reputation_module_result(*inputs) == first
    assert original == (record, proof.model_dump())
    assert before == [obj.model_dump() for obj in inputs]


def test_REG01_campaign_context_cannot_condemn_a_search_url():
    target = "https://search.example.test/"
    report = lab.otx(lab.pulse("Campaign A", ["Family X", "Family Y"]))
    result = analyze(
        target, lab.vt(harmless=20), report,
        lab.adapter(lab.URLhausProvider, {"query_status": "no_results"}), lab.phish(lab.OTHER),
    ).module_result
    assert result.risk_score == 0
    assert_context(result, "alienvault_otx")


def test_REG02_shared_host_with_mixed_user_downloads():
    rows = [lab.row(f"https://{lab.HOST}/user-{i}/download/file.exe", activity)
            for i, activity in enumerate(("online", "online", "offline"))]
    result = analyze(
        lab.HOST, lab.vt(harmless=20), lab.stub("alienvault_otx", "harmless"),
        lab.host_feed(*rows), lab.phish("https://unrelated.example.test/login"),
    ).module_result
    assert result.risk_score == 0
    assert_context(result, "urlhaus")


def test_REG03_exact_active_download_on_the_same_host_is_detected_once():
    target = f"https://{lab.HOST}/user-0/download/file.exe"
    result = analyze(target, lab.exact(url=target)).module_result
    assert result.risk_score > 0
    assert "REP_MALWARE_DETECTED" in {f.code for f in result.findings}
    winner, = [c for c in contributions(result) if c["included"]]
    assert winner["points"] == result.risk_score


def test_REG04_offline_exact_download_is_historical_not_safe():
    target = f"https://{lab.HOST}/old-file.exe"
    result = analyze(target, lab.exact("offline", url=target)).module_result
    assert result.risk_score is None
    assert_context(result, "urlhaus")


# G2 — Ham analizden doğrulanmış kanıta geçiş ve geçmiş kayıt tutarlılığı.
def _assert_single_vt(run):
    assert run.scores.risk.score == 65
    assert [c.code for c in run.included] == ["REP_MALICIOUS_VERDICT"]
    result = to_reputation_module_result(run.analysis, run.context, run.scores)
    direct = [f for f in result.findings if f.code in DIRECT_CODES]
    assert [f.code for f in direct] == ["REP_MALICIOUS_VERDICT"]
    assert [e.source for e in direct[0].evidence] == ["virustotal"]
    winner, = [row for row in contributions(result) if row["included"]]
    assert winner["code"] == direct[0].code and winner["points"] == result.risk_score


def test_G2_01_legacy_unverified_verdict_keeps_valid_vt():
    record, _ = lab.collect(lab.URL, lab.stub("virustotal", "malicious"),
                            lab.stub("urlhaus", "malicious"))
    _assert_single_vt(lab.evaluate(record, None))


def test_G2_02_multiple_becomes_single_when_activity_unverified():
    run = lab.run(lab.URL, lab.stub("virustotal", "malicious"),
                  lab.stub("urlhaus", "malicious", malware_indicators=[lab.URL]))
    assert set(run.context.provider_verdicts.values()) == {"malicious"}
    assert len(run.context.provider_verdicts) == 2
    _assert_single_vt(run)


def test_G2_03_empty_observations_do_not_establish_active_urlhaus():
    record, proof = lab.collect(lab.URL, lab.stub("urlhaus", "malicious"))
    source, = proof.providers
    assert source.provider == "urlhaus" and not source.observations
    assert lab.evaluate(record, proof).scores.risk.score is None
    result = analyze(lab.URL, lab.stub("urlhaus", "malicious")).module_result
    assert result.risk_score is None
    assert not DIRECT_CODES.intersection(f.code for f in result.findings)


def test_G2_04_raw_urlhaus_exact_without_activity_is_not_active():
    record, _ = lab.collect(lab.URL, lab.stub("urlhaus", "malicious",
                                             malware_indicators=[lab.URL]))
    run = lab.evaluate(record, None)
    assert run.scores.risk.score is None and not run.included
    result = to_reputation_module_result(run.analysis, run.context, run.scores)
    assert not DIRECT_CODES.intersection(f.code for f in result.findings)


def test_G2_05_pulse_named_after_target_is_not_phishing():
    record, proof = lab.collect(lab.URL, lab.otx(lab.pulse(lab.URL)), lab.vt(harmless=8))
    assert lab.URL in record["raw_data"]["phishing_indicators"]
    for evidence in (None, proof):
        run = lab.evaluate(record, evidence)
        assert run.scores.risk.score == 0 and not run.included
        result = to_reputation_module_result(run.analysis, run.context, run.scores)
        assert "REP_PHISHING_DETECTED" not in {f.code for f in result.findings}


def test_G2_06_exact_vt_survives_campaign_and_unrelated_feed():
    result = analyze(lab.URL, lab.vt(malicious=5), lab.otx(lab.pulse()),
                     lab.exact("offline")).module_result
    finding, = [f for f in result.findings if f.code == "REP_MALWARE_DETECTED"]
    assert {e.source for e in finding.evidence} == {"virustotal"}
    assert result.risk_score > 0


def test_G2_07_snapshot_rejects_other_assessment():
    import pytest
    from modules.reputation.anomaly.snapshot import snapshot_from_record

    record, proof = lab.collect(lab.URL, lab.vt(harmless=8))
    snapshot_from_record(record, evidence_context=proof)
    with pytest.raises(ValueError):
        snapshot_from_record(dict(record, assessment_id=str(UUID(int=77))), evidence_context=proof)


def test_G2_08_snapshot_rejects_other_observation_time():
    import pytest
    from datetime import timedelta
    from modules.reputation.anomaly.snapshot import snapshot_from_record

    record, proof = lab.collect(lab.URL, lab.vt(harmless=8))
    snapshot_from_record(record, evidence_context=proof)
    changed = (proof.observed_at - timedelta(seconds=1)).isoformat()
    with pytest.raises(ValueError):
        snapshot_from_record(dict(record, collected_at=changed), evidence_context=proof)


def _scope_pair():
    from datetime import timedelta
    from modules.reputation.anomaly.snapshot import snapshot_from_record

    previous, _ = lab.collect(lab.URL, lab.stub("virustotal", "harmless"))
    record, proof = lab.collect(lab.URL, lab.stub("virustotal", "malicious"))
    previous["collected_at"] = (proof.observed_at - timedelta(hours=1)).isoformat()
    return snapshot_from_record(previous), record, proof


def test_G2_09_raw_to_verified_skips_verdict_delta():
    from modules.reputation.anomaly.snapshot import snapshot_from_record
    from modules.reputation.anomaly.detector import evaluate_reputation_anomalies

    old, record, proof = _scope_pair()
    current = snapshot_from_record(record, evidence_context=proof)
    assert (old.scope_version, current.scope_version) == ("raw-v2", "verified-v2")
    findings, _ = evaluate_reputation_anomalies(current, [old])
    assert {f.code for f in findings} <= {"REP_NO_BASELINE"}


def test_G2_10_historical_evidence_rejects_mixed_scope():
    import pytest
    from modules.reputation.evidence.generation import build_finding_evidence

    old, record, proof = _scope_pair()
    run = lab.evaluate(record, proof, history=[old])
    finding, = [f for f in run.analysis.findings if f.code == "REP_NEW_MALICIOUS_VERDICT"]
    history = {old.collection_id: old}
    raw = lab.evaluate(record, None, history=[old])
    assert build_finding_evidence(finding, raw.context, history=history)
    with pytest.raises(ValueError):
        build_finding_evidence(finding, run.context, history=history)


def test_G3_01_direct_features_follow_confirmed_verdicts():
    from modules.reputation.scoring.context import direct_context

    run = lab.run(lab.URL, lab.stub("virustotal", "malicious"),
                  lab.stub("urlhaus", "malicious", malware_indicators=[lab.URL]))
    before = run.context.model_dump()
    direct = direct_context(run.context)
    assert direct.provider_verdicts == {"virustotal": "malicious", "urlhaus": "unknown"}
    assert direct.features["malicious_count"] == direct.features["unknown_count"] == 1
    assert direct.features["malware_indicator_count"] == len(direct.malware_indicators) == 0
    assert direct_context(direct) == direct
    assert run.context.model_dump() == before


def test_G3_02_conflict_removed_from_features():
    from modules.reputation.scoring.context import direct_context

    run = lab.run(lab.URL, lab.vt(harmless=5), lab.stub("urlhaus", "malicious"))
    assert run.context.features["has_verdict_conflict"]
    direct = direct_context(run.context)
    assert not direct.features["has_verdict_conflict"]
    assert direct.features["malicious_ratio"] == 0
    assert run.scores.risk.score == 0


def _filtered_indicator(category, code):
    from modules.reputation.scoring.context import direct_context, resolved_findings

    alt = lab.URL.replace(lab.HOST, lab.HOST.upper())
    vt = lab.stub("virustotal", "malicious", **{category + "_indicators": [lab.URL]})
    otx = lab.otx(lab.pulse(alt, [alt]))
    run = lab.run(lab.URL, vt, otx)
    before = run.analysis.model_dump()
    key = category + "_indicator_count"
    original, = [f for f in run.analysis.findings if f.code == code]
    assert original.basis[key] == 2
    direct = direct_context(run.context)
    rows = resolved_findings(run.analysis, run.context, direct)
    final, = [f for f in rows if f.code == code]
    assert final.basis[key] == 1
    public = to_reputation_module_result(run.analysis, run.context, run.scores)
    item, = [f for f in public.findings if f.code == code]
    assert [e.source for e in item.evidence] == ["virustotal"]
    assert item.rationale == final.rationale and item.rationale.startswith("1 ")
    assert run.analysis.model_dump() == before


def test_G3_03_phishing_count_after_filtering():
    _filtered_indicator("phishing", "REP_PHISHING_DETECTED")


def test_G3_04_malware_count_after_filtering():
    _filtered_indicator("malware", "REP_MALWARE_DETECTED")


def test_G3_05_unconfirmed_legacy_risk_has_a_public_explanation():
    record, _ = lab.collect(lab.URL, lab.stub("urlhaus", "malicious",
                                              malware_indicators=[lab.URL]))
    run = lab.evaluate(record, None)
    result = to_reputation_module_result(run.analysis, run.context, run.scores)
    assert result.risk_score is None
    assert not DIRECT_CODES.intersection(f.code for f in result.findings)
    quality, = [f for f in result.findings if f.code == "REP_INSUFFICIENT_DATA"]
    assert quality.severity == "info" and quality.rationale and quality.evidence
    assert not any(c["included"] for c in contributions(result))


def test_G3_06_verified_history_round_trip():
    from datetime import timedelta
    from modules.reputation.anomaly.snapshot import snapshot_from_record

    previous, old_proof = lab.collect(lab.URL, lab.stub("virustotal", "harmless"))
    record, proof = lab.collect(lab.URL, lab.stub("virustotal", "malicious"))
    earlier = proof.observed_at - timedelta(hours=1)
    previous["collected_at"] = earlier.isoformat()
    old_proof = old_proof.model_copy(update={"observed_at": earlier})
    old = snapshot_from_record(previous, evidence_context=old_proof)
    analysis = lab.analyze_reputation(record, evidence_context=proof, history=[old])
    context = lab.build_scoring_context(record, evidence_context=proof)
    result = to_reputation_module_result(analysis, context, score_reputation(analysis, context),
                                         history={old.collection_id: old})
    change, = [f for f in result.findings if f.code == "REP_NEW_MALICIOUS_VERDICT"]
    hist, = [e for e in change.evidence if e.source == "reputation_history"]
    assert hist.observed_at == earlier
    assert hist.raw["previous_collection_id"] == str(old.collection_id)
    assert hist.raw["current_collection_id"] == record["collection_id"]
    assert ModuleResult.model_validate_json(result.model_dump_json()) == result


def test_G3_07_remaining_verdict_ratio_follows_filtered_sources():
    from modules.reputation.scoring.context import direct_context, resolved_findings

    record, _ = lab.collect(lab.URL, lab.stub("virustotal", "suspicious"),
                            lab.stub("urlhaus", "malicious", malware_indicators=[lab.URL]))
    run = lab.evaluate(record, None)
    before = run.analysis.model_dump()
    original, = [f for f in run.analysis.findings if f.code == "REP_SUSPICIOUS_VERDICT"]
    assert original.basis["suspicious_ratio"] == 0.5
    direct = direct_context(run.context)
    rows = resolved_findings(run.analysis, run.context, direct)
    final, = [f for f in rows if f.code == "REP_SUSPICIOUS_VERDICT"]
    assert final.providers == ["virustotal"]
    assert final.basis == {"suspicious_count": 1, "suspicious_ratio": 1.0}
    assert "REP_MALICIOUS_VERDICT" not in {f.code for f in rows}
    assert run.analysis.model_dump() == before


def test_G3_08_filtering_keeps_additional_basis_fields():
    from modules.reputation.scoring.context import direct_context, resolved_findings

    alt = lab.URL.replace(lab.HOST, lab.HOST.upper())
    run = lab.run(lab.URL, lab.stub("virustotal", "malicious", phishing_indicators=[lab.URL]),
                  lab.otx(lab.pulse(alt, [alt])))
    finding, = [f for f in run.analysis.findings if f.code == "REP_PHISHING_DETECTED"]
    finding.basis["rule_note"] = "synthetic"
    rows = resolved_findings(run.analysis, run.context, direct_context(run.context))
    final, = [f for f in rows if f.code == "REP_PHISHING_DETECTED"]
    assert final.basis == {"phishing_indicator_count": 1, "rule_note": "synthetic"}
    assert finding.basis["phishing_indicator_count"] == 2
