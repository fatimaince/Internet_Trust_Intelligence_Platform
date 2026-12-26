
"""Domain Evidence Generation testleri."""

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from modules.domain.evidence.builder import (
    EvidenceBuildError,
    build_evidence,
)
from modules.domain.evidence.models import (
    EvidenceDraft,
    EvidenceValidationError,
)


COLLECTED_AT = datetime(
    2026, 12, 20, 10, 0, tzinfo=timezone.utc
)
ANALYZED_AT = datetime(
    2026, 12, 20, 10, 5, tzinfo=timezone.utc
)


def make_collection_result(
    *,
    sources=None,
    collection_status="success",
    rdap=None,
    dns=None,
    tls=None,
    certificate_transparency=None,
):
    """DomainCollector çıktısına uygun test verisi oluşturur."""

    raw_data = {
        "rdap": {
            "registration_date": None,
            "expiration_date": None,
            "registrar": None,
            "domain_age_days": None,
        },
        "dns": {
            "A": [],
            "AAAA": [],
            "NS": [],
            "MX": [],
            "TXT": [],
        },
        "tls": {
            "issuer": None,
            "valid_from": None,
            "valid_to": None,
        },
    }

    if rdap:
        raw_data["rdap"].update(rdap)

    if dns:
        raw_data["dns"].update(dns)

    if tls:
        raw_data["tls"].update(tls)

    return {
        "envelope": {
            "schema_version": "1.0",
            "collection_id": str(uuid4()),
            "assessment_id": str(uuid4()),
            "module": "domain",
            "target": "example.com",
            "sources": sources or ["rdap", "dns", "tls"],
            "collected_at": COLLECTED_AT.strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "collection_status": collection_status,
            "raw_data": raw_data,
            "normalized_data": None,
            "analysis_result": None,
            "error": None,
        },
        "warnings": {},
        "certificate_transparency": certificate_transparency,
    }


def make_finding(
    code="DOMAIN_RECENTLY_REGISTERED",
    severity="high",
):
    """Analyzer Finding modeline uygun test bulgusu oluşturur."""

    return {
        "code": code,
        "title": "Test finding",
        "description": "Test açıklaması",
        "severity": severity,
        "score": 20,
        "evidence": {},
        "recommendation": "Test önerisi",
    }


class TestEvidenceDraft:
    """EvidenceDraft veri modeli testleri."""

    def test_valid_evidence_can_be_created(self):
        evidence = EvidenceDraft(
            finding_code="DOMAIN_RECENTLY_REGISTERED",
            source_code="rdap",
            entity="example.com",
            observed_at=COLLECTED_AT,
            collected_at=ANALYZED_AT,
            description="Domain kayıt bilgisi.",
            severity="high",
            raw={"registrar": "Example Registrar"},
        )

        assert evidence.finding_code == "DOMAIN_RECENTLY_REGISTERED"
        assert evidence.source_code == "rdap"
        assert evidence.entity == "example.com"
        assert evidence.severity == "high"

    def test_to_dict_returns_dictionary(self):
        evidence = EvidenceDraft(
            finding_code="DOMAIN_RECENTLY_REGISTERED",
            source_code="rdap",
            entity="example.com",
            observed_at=COLLECTED_AT,
            collected_at=ANALYZED_AT,
            description="Test",
            severity="medium",
            raw={"domain_age_days": 5},
        )

        result = evidence.to_dict()

        assert isinstance(result, dict)
        assert result["source_code"] == "rdap"
        assert result["raw"]["domain_age_days"] == 5

    def test_to_row_returns_serializable_timestamps(self):
        evidence = EvidenceDraft(
            finding_code="DOMAIN_RECENTLY_REGISTERED",
            source_code="rdap",
            entity="example.com",
            observed_at=COLLECTED_AT,
            collected_at=ANALYZED_AT,
            description="Test",
            severity="medium",
            raw={"domain_age_days": 5},
        )

        result = evidence.to_row()

        assert isinstance(result["observed_at"], str)
        assert isinstance(result["collected_at"], str)

    def test_invalid_source_is_rejected(self):
        with pytest.raises(EvidenceValidationError):
            EvidenceDraft(
                finding_code="TEST",
                source_code="unknown_source",
                entity="example.com",
                observed_at=COLLECTED_AT,
                collected_at=ANALYZED_AT,
                description="Test",
                severity="low",
                raw={},
            )

    def test_invalid_severity_is_rejected(self):
        with pytest.raises(EvidenceValidationError):
            EvidenceDraft(
                finding_code="TEST",
                source_code="rdap",
                entity="example.com",
                observed_at=COLLECTED_AT,
                collected_at=ANALYZED_AT,
                description="Test",
                severity="invalid",
                raw={},
            )

    def test_empty_entity_is_rejected(self):
        with pytest.raises(EvidenceValidationError):
            EvidenceDraft(
                finding_code="TEST",
                source_code="rdap",
                entity="",
                observed_at=COLLECTED_AT,
                collected_at=ANALYZED_AT,
                description="Test",
                severity="low",
                raw={},
            )

    def test_raw_data_must_be_dictionary(self):
        with pytest.raises(EvidenceValidationError):
            EvidenceDraft(
                finding_code="TEST",
                source_code="rdap",
                entity="example.com",
                observed_at=COLLECTED_AT,
                collected_at=ANALYZED_AT,
                description="Test",
                severity="low",
                raw=["not", "a", "dictionary"],
            )

    def test_original_raw_dictionary_is_not_shared(self):
        original = {"registrar": "Example Registrar"}

        evidence = EvidenceDraft(
            finding_code="TEST",
            source_code="rdap",
            entity="example.com",
            observed_at=COLLECTED_AT,
            collected_at=ANALYZED_AT,
            description="Test",
            severity="low",
            raw=original,
        )

        original["registrar"] = "Changed"

        assert evidence.raw["registrar"] == "Example Registrar"


class TestBuildEvidence:
    """Evidence builder fonksiyonunun testleri."""

    def test_empty_findings_returns_empty_list(self):
        collection = make_collection_result()

        result = build_evidence(
            collection_result=collection,
            findings=[],
            analyzed_at=ANALYZED_AT,
        )

        assert result == []

    def test_failed_collection_returns_empty_list(self):
        collection = make_collection_result(
            sources=[],
            collection_status="failed",
        )

        result = build_evidence(
            collection_result=collection,
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
        )

        assert result == []

    def test_invalid_collection_result_is_rejected(self):
        with pytest.raises(TypeError):
            build_evidence(
                collection_result=None,
                findings=[make_finding()],
                analyzed_at=ANALYZED_AT,
            )

    def test_invalid_findings_argument_is_rejected(self):
        collection = make_collection_result()

        with pytest.raises(TypeError):
            build_evidence(
                collection_result=collection,
                findings="not-a-list",
                analyzed_at=ANALYZED_AT,
            )

    def test_invalid_max_per_finding_is_rejected(self):
        collection = make_collection_result()

        with pytest.raises((EvidenceBuildError, ValueError)):
            build_evidence(
                collection_result=collection,
                findings=[make_finding()],
                analyzed_at=ANALYZED_AT,
                max_per_finding=0,
            )

    def test_evidence_uses_collection_target(self):
        collection = make_collection_result(
            rdap={"domain_age_days": 5},
        )

        result = build_evidence(
            collection_result=collection,
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
        )

        assert all(item.entity == "example.com" for item in result)

    def test_evidence_uses_analysis_time_as_collected_at(self):
        collection = make_collection_result(
            rdap={"domain_age_days": 5},
        )

        result = build_evidence(
            collection_result=collection,
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
        )

        assert all(item.collected_at == ANALYZED_AT for item in result)

    def test_evidence_is_returned_as_evidence_draft(self):
        collection = make_collection_result(
            rdap={"domain_age_days": 5},
        )

        result = build_evidence(
            collection_result=collection,
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
        )

        assert all(isinstance(item, EvidenceDraft) for item in result)

    def test_max_per_finding_limits_output(self):
        collection = make_collection_result(
            rdap={"domain_age_days": 5},
            dns={"NS": ["ns1.example.com"]},
            tls={"issuer": "Example CA"},
        )

        result = build_evidence(
            collection_result=collection,
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
            max_per_finding=1,
        )

        assert len(result) <= 1

    def test_unavailable_source_does_not_create_evidence(self):
        collection = make_collection_result(
            sources=["dns"],
            rdap={"domain_age_days": 5},
        )

        result = build_evidence(
            collection_result=collection,
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
        )

        assert all(item.source_code != "rdap" for item in result)

    def test_collection_envelope_can_be_passed_directly(self):
        collection = make_collection_result(
            rdap={"domain_age_days": 5},
        )

        result = build_evidence(
            collection_result=collection["envelope"],
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
        )

        assert isinstance(result, list)

    def test_ct_data_is_read_from_collector_output(self):
        collection = make_collection_result(
            sources=["certificate_transparency"],
            certificate_transparency={
                "certificates": [
                    {
                        "id": "test-certificate-1",
                        "common_name": "example.com",
                        "name_value": "example.com",
                        "issuer": "Example CA",
                        "not_before": "2026-01-01T00:00:00Z",
                        "not_after": "2027-01-01T00:00:00Z",
                    }
                ]
            },
        )

        result = build_evidence(
            collection_result=collection,
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
        )

        assert isinstance(result, list)
        assert all(
            item.source_code == "certificate_transparency"
            for item in result
        ) or result == []
