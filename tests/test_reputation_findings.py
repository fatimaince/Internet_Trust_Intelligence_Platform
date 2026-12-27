"""Reputation risk bulguları için birim testleri."""

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.schemas.integration import (
    EvidenceItem,
    Finding,
    ModuleResult,
)
from modules.reputation.analyzers.findings import (
    ReputationFinding,
    ReputationAnalysis,
)

@pytest.fixture
def finding_data():
    return {
        "code": "REP_MALICIOUS_VERDICT",
        "title": "Malicious provider verdict",
        "category": "indicator",
        "severity": "high",
        "rationale": "One provider reported a malicious verdict.",
        "entity": "example.com",
        "providers": ["virustotal"],
        "basis": {
            "malicious_count": 1,
        },
        "is_anomaly": False,
        "evidence": [],
    }


def test_valid_finding(finding_data):
    finding = ReputationFinding(**finding_data)

    assert finding.code == "REP_MALICIOUS_VERDICT"
    assert finding.category == "indicator"
    assert finding.severity == "high"
    assert finding.entity == "example.com"


def test_finding_providers(finding_data):
    finding = ReputationFinding(**finding_data)

    assert finding.providers == ["virustotal"]


def test_finding_basis(finding_data):
    finding = ReputationFinding(**finding_data)

    assert finding.basis["malicious_count"] == 1


def test_invalid_severity_is_rejected(finding_data):
    finding_data["severity"] = "dangerous"

    with pytest.raises(ValidationError):
        ReputationFinding(**finding_data)


def test_invalid_category_is_rejected(finding_data):
    finding_data["category"] = "invalid_category"

    with pytest.raises(ValidationError):
        ReputationFinding(**finding_data)


def test_empty_code_is_rejected(finding_data):
    finding_data["code"] = ""

    with pytest.raises(ValidationError):
        ReputationFinding(**finding_data)


def test_invalid_code_prefix_is_rejected(finding_data):
    finding_data["code"] = "DOMAIN_MALICIOUS"

    with pytest.raises(ValidationError):
        ReputationFinding(**finding_data)


def test_empty_title_is_rejected(finding_data):
    finding_data["title"] = "   "

    with pytest.raises(ValidationError):
        ReputationFinding(**finding_data)


def test_empty_rationale_is_rejected(finding_data):
    finding_data["rationale"] = ""

    with pytest.raises(ValidationError):
        ReputationFinding(**finding_data)


def test_empty_entity_is_rejected(finding_data):
    finding_data["entity"] = " "

    with pytest.raises(ValidationError):
        ReputationFinding(**finding_data)


def test_default_anomaly_value(finding_data):
    finding_data.pop("is_anomaly")

    finding = ReputationFinding(**finding_data)

    assert finding.is_anomaly is False


def test_default_providers(finding_data):
    finding_data.pop("providers")

    finding = ReputationFinding(**finding_data)

    assert finding.providers == []


def test_default_basis(finding_data):
    finding_data.pop("basis")

    finding = ReputationFinding(**finding_data)

    assert finding.basis == {}


def test_default_evidence(finding_data):
    finding_data.pop("evidence")

    finding = ReputationFinding(**finding_data)

    assert finding.evidence == []


def test_extra_field_is_rejected(finding_data):
    finding_data["unexpected_field"] = "invalid"

    with pytest.raises(ValidationError):
        ReputationFinding(**finding_data)


def test_finding_serialization(finding_data):
    finding = ReputationFinding(**finding_data)

    result = finding.model_dump()

    assert isinstance(result, dict)
    assert result == finding_data


def test_independent_default_lists(finding_data):
    finding_data.pop("providers")

    first = ReputationFinding(**finding_data)
    second = ReputationFinding(**finding_data)

    first.providers.append("openphish")

    assert second.providers == []


@pytest.mark.parametrize(
    "severity",
    ["info", "low", "medium", "high", "critical"],
)
def test_supported_severity_levels(finding_data, severity):
    finding_data["severity"] = severity

    finding = ReputationFinding(**finding_data)

    assert finding.severity == severity


@pytest.mark.parametrize(
    "category",
    ["indicator", "data_quality", "anomaly"],
)
def test_supported_categories(finding_data, category):
    finding_data["category"] = category
    finding_data["is_anomaly"] = category == "anomaly"

    finding = ReputationFinding(**finding_data)

    assert finding.category == category


def test_invalid_evidence_is_rejected(finding_data):
    finding_data["evidence"] = [
        {"unexpected_field": "invalid"}
    ]

    with pytest.raises(ValidationError):
        ReputationFinding(**finding_data)


def test_finding_inherits_common_finding(finding_data):
    finding = ReputationFinding(**finding_data)

    assert isinstance(finding, Finding)


def test_valid_common_evidence(finding_data):
    evidence = EvidenceItem(
        source="virustotal",
        entity="example.com",
        observed_at=datetime.now(timezone.utc),
        description="Malicious verdict reported by provider.",
        severity="high",
        raw={
            "verdict": "malicious",
        },
    )

    finding_data["evidence"] = [evidence]

    finding = ReputationFinding(**finding_data)

    assert len(finding.evidence) == 1
    assert isinstance(finding.evidence[0], EvidenceItem)
    assert finding.evidence[0].source == "virustotal"
    assert finding.evidence[0].severity == "high"


def test_finding_is_compatible_with_module_result(finding_data):
    finding = ReputationFinding(**finding_data)

    result = ModuleResult(
        module="reputation",
        entity="example.com",
        risk_score=None,
        confidence_score=None,
        findings=[finding],
        analyzed_at=datetime.now(timezone.utc),
    )

    assert result.module == "reputation"
    assert result.entity == "example.com"
    assert len(result.findings) == 1
    assert result.findings[0].code == "REP_MALICIOUS_VERDICT"
    assert result.findings[0].severity == "high"


def test_module_result_json_serialization(finding_data):
    finding = ReputationFinding(**finding_data)

    result = ModuleResult(
        module="reputation",
        entity="example.com",
        findings=[finding],
        analyzed_at=datetime.now(timezone.utc),
    )

    json_result = result.model_dump_json()

    restored = ModuleResult.model_validate_json(json_result)

    assert restored.module == "reputation"
    assert restored.entity == "example.com"
    assert restored.findings[0].code == finding.code
    assert restored.findings[0].title == finding.title
    assert restored.findings[0].severity == finding.severity
    assert restored.findings[0].rationale == finding.rationale


def test_evidence_survives_module_result_serialization(
    finding_data,
):
    evidence = EvidenceItem(
        source="virustotal",
        entity="example.com",
        observed_at=datetime.now(timezone.utc),
        description="Malicious verdict detected.",
        severity="high",
    )

    finding_data["evidence"] = [evidence]

    finding = ReputationFinding(**finding_data)

    result = ModuleResult(
        module="reputation",
        entity="example.com",
        findings=[finding],
        analyzed_at=datetime.now(timezone.utc),
    )

    restored = ModuleResult.model_validate_json(
        result.model_dump_json()
    )

    assert len(restored.findings[0].evidence) == 1
    assert restored.findings[0].evidence[0].source == "virustotal"
    assert restored.findings[0].evidence[0].severity == "high"

@pytest.fixture
def analysis_data(finding_data):
    return {
        "assessment_id": str(uuid4()),
        "collection_id": str(uuid4()),
        "entity": "example.com",
        "collection_status": "success",
        "analyzed_at": datetime.now(timezone.utc),
        "rules_version": "1.0.0",
        "rules_evaluated": [
            "REP_MALICIOUS_VERDICT",
        ],
        "findings": [
            ReputationFinding(**finding_data),
        ],
    }


def test_valid_reputation_analysis(analysis_data):
    analysis = ReputationAnalysis(**analysis_data)

    assert analysis.entity == "example.com"
    assert analysis.collection_status == "success"
    assert analysis.rules_version == "1.0.0"
    assert len(analysis.findings) == 1


def test_analysis_contains_reputation_findings(analysis_data):
    analysis = ReputationAnalysis(**analysis_data)

    assert isinstance(
        analysis.findings[0],
        ReputationFinding,
    )

    assert analysis.findings[0].code == "REP_MALICIOUS_VERDICT"


def test_analysis_without_findings(analysis_data):
    analysis_data["findings"] = []

    analysis = ReputationAnalysis(**analysis_data)

    assert analysis.findings == []


def test_invalid_assessment_id_is_rejected(analysis_data):
    analysis_data["assessment_id"] = "invalid-id"

    with pytest.raises(ValidationError):
        ReputationAnalysis(**analysis_data)


def test_invalid_collection_id_is_rejected(analysis_data):
    analysis_data["collection_id"] = "invalid-id"

    with pytest.raises(ValidationError):
        ReputationAnalysis(**analysis_data)


def test_invalid_collection_status_is_rejected(analysis_data):
    analysis_data["collection_status"] = "invalid"

    with pytest.raises(ValidationError):
        ReputationAnalysis(**analysis_data)


def test_empty_analysis_entity_is_rejected(analysis_data):
    analysis_data["entity"] = "   "

    with pytest.raises(ValidationError):
        ReputationAnalysis(**analysis_data)


def test_empty_rules_version_is_rejected(analysis_data):
    analysis_data["rules_version"] = ""

    with pytest.raises(ValidationError):
        ReputationAnalysis(**analysis_data)


def test_analysis_default_findings(analysis_data):
    analysis_data.pop("findings")

    analysis = ReputationAnalysis(**analysis_data)

    assert analysis.findings == []


def test_analysis_default_rules(analysis_data):
    analysis_data.pop("rules_evaluated")
    analysis_data["findings"] = []

    analysis = ReputationAnalysis(**analysis_data)

    assert analysis.rules_evaluated == []


def test_analysis_invalid_timestamp_is_rejected(analysis_data):
    analysis_data["analyzed_at"] = datetime(2026, 1, 1)

    with pytest.raises(ValidationError):
        ReputationAnalysis(**analysis_data)


def test_analysis_extra_field_is_rejected(analysis_data):
    analysis_data["unexpected_field"] = "invalid"

    with pytest.raises(ValidationError):
        ReputationAnalysis(**analysis_data)


def test_analysis_entity_mismatch_is_rejected(analysis_data):
    analysis_data["entity"] = "different.example"

    with pytest.raises(ValidationError):
        ReputationAnalysis(**analysis_data)


def test_analysis_preserves_provider_information(analysis_data):
    analysis = ReputationAnalysis(**analysis_data)

    result = analysis.model_dump()

    assert result["findings"][0]["providers"] == [
        "virustotal"
    ]

    assert result["findings"][0]["basis"] == {
        "malicious_count": 1
    }


def test_analysis_json_serialization(analysis_data):
    analysis = ReputationAnalysis(**analysis_data)

    serialized = analysis.model_dump_json()

    restored = ReputationAnalysis.model_validate_json(
        serialized
    )

    assert restored == analysis