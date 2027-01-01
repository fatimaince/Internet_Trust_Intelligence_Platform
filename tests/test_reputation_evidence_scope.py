"""S01–S14. Hedef kapsamı ve geriye uyumlu kanıt doğrulaması."""

import json
from uuid import UUID

import pytest
from pydantic import ValidationError

from modules.reputation.evidence.models import (
    EvidenceObservation, ProviderEvidence, ReputationEvidenceContext,
)
from modules.reputation.scoring.context import build_scoring_context
from modules.reputation.targets import parse_target
from . import test_reputation_provider_scope as lab

offline = lab.offline


def scope(target, provider, category="malware"):
    _, evidence = lab.collect(target, provider)
    observation, = lab.observations(evidence, category)
    return lab.field(observation, "scope")


def test_S01_exact_domain():
    assert scope(lab.HOST, lab.vt(malicious=4)) == "exact_domain"


def test_S02_exact_url():
    assert scope(lab.URL, lab.exact()) == "exact_url"


def test_S03_exact_ip():
    assert scope(lab.IP, lab.vt(malicious=4)) == "exact_ip"


def test_S04_same_host_other_path_is_not_target():
    result = lab.run(lab.URL, lab.stub("urlhaus", malware_indicators=[lab.OTHER]))
    assert not result.included
    obs, = lab.observations(result.evidence, "malware")
    assert lab.field(obs, "scope") in {"hosted_content", "related_indicator"}


def test_S05_subdomain_is_not_parent():
    target = parse_target(lab.HOST)
    provider = lab.phish(f"https://sub.{lab.HOST}/login")
    result = provider.lookup(target)
    assert result.verdict == "unknown"
    assert not result.phishing_indicators


def test_S06_even_url_shaped_pulse_name_is_campaign_context():
    assert scope(lab.URL, lab.otx(lab.pulse(lab.URL)), "phishing") == "campaign_context"


def test_S07_family_name_is_campaign_context():
    report = lab.pulse(families=["Family Z"], phishing=False)
    assert scope(lab.URL, lab.otx(report)) == "campaign_context"


def test_S08_unbound_observation_has_unknown_scope():
    observation = EvidenceObservation(
        provider="virustotal", indicator_category="malware",
        value_type="target", value=lab.HOST,
    )
    assert lab.field(observation, "scope") == "unknown"


def test_S09_host_case_is_insensitive_for_exact_urls():
    spelling = lab.URL.replace(lab.HOST, lab.HOST.upper())
    result = lab.phish(spelling).lookup(parse_target(lab.URL))
    assert result.verdict == "malicious"
    assert result.phishing_indicators


def test_S10_distinct_paths_including_terminal_slash_do_not_match():
    target = f"https://{lab.HOST}/Login"
    feed = lab.phish(target.lower(), target + "/")
    result = feed.lookup(parse_target(target))
    assert not result.phishing_indicators
    assert result.verdict == "unknown"


def test_S11_query_case_and_trailing_slash_are_significant():
    feed = lab.phish(lab.URL.replace("Sample", "sample"), lab.URL + "/")
    result = feed.lookup(parse_target(lab.URL))
    assert not result.phishing_indicators
    assert result.verdict == "unknown"


def test_S12_legacy_evidence_json_round_trip_without_new_fields():
    legacy = {
        "assessment_id": str(lab.ASSESSMENT), "collection_id": str(UUID(int=12)),
        "entity": lab.URL, "observed_at": "2026-12-04T10:00:00Z",
        "collection_status": "success", "provenance_status": "complete",
        "providers": [{
            "provider": "alienvault_otx", "verdict": "suspicious",
            "observations": [{
                "provider": "alienvault_otx", "value_type": "pulse_name",
                "indicator_category": "phishing", "value": "Campaign A",
            }],
        }],
    }
    context = ReputationEvidenceContext.model_validate_json(json.dumps(legacy))
    assert context.collection_id == UUID(int=12)
    assert context.providers[0].observations[0].value_type == "pulse_name"
    assert ReputationEvidenceContext.model_validate_json(context.model_dump_json()) == context


def test_S13_other_collection_evidence_is_rejected():
    record, evidence = lab.collect(lab.URL, lab.exact())
    foreign = evidence.model_copy(update={"collection_id": UUID(int=13)})
    with pytest.raises(ValueError, match="collection_id"):
        build_scoring_context(record, evidence_context=foreign)


def test_S14_observation_owner_must_match_provider():
    observation = EvidenceObservation(
        provider="openphish", indicator_category="phishing", value_type="url", value=lab.URL,
    )
    with pytest.raises(ValidationError, match="provider"):
        ProviderEvidence(provider="urlhaus", verdict="unknown", observations=(observation,))
