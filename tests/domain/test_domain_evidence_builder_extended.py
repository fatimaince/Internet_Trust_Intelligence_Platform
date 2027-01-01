from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from modules.domain.evidence.builder import (
    _build_finding_evidence,
    build_evidence,
)
from modules.domain.evidence.helpers import EvidenceBuildError
from modules.domain.evidence.models import EvidenceValidationError


NOW = datetime(2025, 1, 1, tzinfo=timezone.utc)


def make_metadata():
    return {
        "target": "example.com",
        "collected_at": NOW,
        "analyzed_at": NOW,
        "envelope": {},
        "sources": {"rdap", "dns", "tls"},
        "collection_status": "success",
    }


def make_finding():
    return {
        "code": "DOMAIN_TEST",
        "severity": "medium",
        "title": "Test finding",
        "description": "Test description",
    }


def make_collection_result():
    return {
        "target": "example.com",
        "status": "success",
        "sources": {},
    }


def test_build_finding_evidence_skips_unavailable_sources():
    metadata = make_metadata()

    with (
        patch(
            "modules.domain.evidence.builder.get_finding_sources",
            return_value=["unknown"],
        ),
        patch(
            "modules.domain.evidence.builder.build_source_raw"
        ) as raw_builder,
    ):
        result = _build_finding_evidence(
            make_finding(),
            metadata,
            make_collection_result(),
            10,
        )

    assert result == []
    raw_builder.assert_not_called()


def test_build_finding_evidence_skips_none_raw():
    metadata = make_metadata()

    with (
        patch(
            "modules.domain.evidence.builder.get_finding_sources",
            return_value=["rdap"],
        ),
        patch(
            "modules.domain.evidence.builder.build_source_raw",
            return_value=None,
        ),
        patch(
            "modules.domain.evidence.builder._create_evidence"
        ) as create,
    ):
        result = _build_finding_evidence(
            make_finding(),
            metadata,
            make_collection_result(),
            10,
        )

    assert result == []
    create.assert_not_called()


def test_build_finding_evidence_skips_empty_raw():
    metadata = make_metadata()

    with (
        patch(
            "modules.domain.evidence.builder.get_finding_sources",
            return_value=["rdap"],
        ),
        patch(
            "modules.domain.evidence.builder.build_source_raw",
            return_value={},
        ),
        patch(
            "modules.domain.evidence.builder._create_evidence"
        ) as create,
    ):
        result = _build_finding_evidence(
            make_finding(),
            metadata,
            make_collection_result(),
            10,
        )

    assert result == []
    create.assert_not_called()


def test_build_finding_evidence_returns_empty_without_source_codes():
    with patch(
        "modules.domain.evidence.builder.get_finding_sources",
        return_value=[],
    ):
        result = _build_finding_evidence(
            make_finding(),
            make_metadata(),
            make_collection_result(),
            10,
        )

    assert result == []


def test_build_finding_evidence_reraises_validation_error():
    metadata = make_metadata()
    validation_error = EvidenceValidationError("invalid evidence")

    with (
        patch(
            "modules.domain.evidence.builder.get_finding_sources",
            return_value=["rdap"],
        ),
        patch(
            "modules.domain.evidence.builder.build_source_raw",
            return_value={"name": "example"},
        ),
        patch(
            "modules.domain.evidence.builder._create_evidence",
            side_effect=validation_error,
        ),
    ):
        with pytest.raises(EvidenceValidationError) as exc:
            _build_finding_evidence(
                make_finding(),
                metadata,
                make_collection_result(),
                10,
            )

    assert exc.value is validation_error


@pytest.mark.parametrize(
    "error",
    [
        TypeError("invalid type"),
        ValueError("invalid value"),
    ],
)
def test_build_finding_evidence_wraps_creation_errors(error):
    metadata = make_metadata()

    with (
        patch(
            "modules.domain.evidence.builder.get_finding_sources",
            return_value=["rdap"],
        ),
        patch(
            "modules.domain.evidence.builder.build_source_raw",
            return_value={"name": "example"},
        ),
        patch(
            "modules.domain.evidence.builder._create_evidence",
            side_effect=error,
        ),
    ):
        with pytest.raises(EvidenceBuildError) as exc:
            _build_finding_evidence(
                make_finding(),
                metadata,
                make_collection_result(),
                10,
            )

    assert "DOMAIN_TEST" in str(exc.value)
    assert "rdap" in str(exc.value)
    assert exc.value.__cause__ is error


def test_build_finding_evidence_stops_at_maximum():
    metadata = make_metadata()
    created = []

    def create_evidence(*, finding, source_code, metadata, raw):
        created.append(source_code)
        return object()

    with (
        patch(
            "modules.domain.evidence.builder.get_finding_sources",
            return_value=["rdap", "dns", "tls"],
        ),
        patch(
            "modules.domain.evidence.builder.build_source_raw",
            side_effect=[
                {"value": "rdap"},
                {"value": "dns"},
                {"value": "tls"},
            ],
        ),
        patch(
            "modules.domain.evidence.builder._create_evidence",
            side_effect=create_evidence,
        ),
    ):
        result = _build_finding_evidence(
            make_finding(),
            metadata,
            make_collection_result(),
            2,
        )

    assert len(result) == 2
    assert created == ["rdap", "dns"]


def test_build_evidence_deduplicates_same_finding_source_and_entity():
    finding = make_finding()

    with (
        patch(
            "modules.domain.evidence.builder.get_collection_metadata",
            return_value=make_metadata(),
        ),
        patch(
            "modules.domain.evidence.builder.normalize_finding",
            side_effect=lambda value: value,
        ),
        patch(
            "modules.domain.evidence.builder._build_finding_evidence",
            return_value=[
                type(
                    "Record",
                    (),
                    {
                        "finding_code": "DOMAIN_TEST",
                        "source_code": "rdap",
                        "entity": "example.com",
                    },
                )()
            ],
        ),
    ):
        result = build_evidence(
            make_collection_result(),
            [finding, finding],
            analyzed_at=NOW,
        )

    assert len(result) == 1


def test_build_evidence_keeps_records_with_different_entities():
    findings = [
        {"code": "DOMAIN_TEST", "severity": "medium"},
        {"code": "DOMAIN_TEST", "severity": "medium"},
    ]

    records = [
        type(
            "Record",
            (),
            {
                "finding_code": "DOMAIN_TEST",
                "source_code": "rdap",
                "entity": "example.com",
            },
        )(),
        type(
            "Record",
            (),
            {
                "finding_code": "DOMAIN_TEST",
                "source_code": "rdap",
                "entity": "other.com",
            },
        )(),
    ]

    with (
        patch(
            "modules.domain.evidence.builder.get_collection_metadata",
            return_value=make_metadata(),
        ),
        patch(
            "modules.domain.evidence.builder.normalize_finding",
            side_effect=lambda value: value,
        ),
        patch(
            "modules.domain.evidence.builder._build_finding_evidence",
            side_effect=[[records[0]], [records[1]]],
        ),
    ):
        result = build_evidence(
            make_collection_result(),
            findings,
            analyzed_at=NOW,
        )

    assert len(result) == 2
    assert {record.entity for record in result} == {
        "example.com",
        "other.com",
    }


def test_build_evidence_raises_clear_error_for_non_iterable_findings():
    with pytest.raises(
        TypeError,
        match="findings yinelenebilir bir koleksiyon olmalıdır.",
    ):
        build_evidence(
            collection_result=make_collection_result(),
            findings=123,
            analyzed_at=NOW,
        )
