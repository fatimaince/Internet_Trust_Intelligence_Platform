import json
from datetime import datetime, timezone, timedelta

import pytest

from modules.domain.evidence.models import (
    EvidenceDraft,
    EvidenceValidationError,
    MAX_RAW_DEPTH,
    MAX_RAW_ITEMS,
    MAX_STRING_LENGTH,
)


def make_evidence(**overrides):
    data = {
        "finding_code": "DOMAIN_EXPIRED",
        "source_code": "rdap",
        "entity": "example.com",
        "observed_at": datetime(2025, 1, 1, tzinfo=timezone.utc),
        "collected_at": datetime(2025, 1, 2, tzinfo=timezone.utc),
        "description": "Domain expiration evidence",
        "severity": "high",
        "raw": {"domain_age_days": 100},
    }
    data.update(overrides)
    return EvidenceDraft(**data)


# Zorunlu metin alanları

@pytest.mark.parametrize(
    "field",
    ["finding_code", "source_code", "entity", "description"],
)
@pytest.mark.parametrize("value", [None, 123, [], {}])
def test_required_string_fields_reject_non_strings(field, value):
    with pytest.raises(EvidenceValidationError):
        make_evidence(**{field: value})


@pytest.mark.parametrize(
    "field",
    ["finding_code", "source_code", "entity", "description"],
)
@pytest.mark.parametrize("value", ["", "   ", "\n\t"])
def test_required_string_fields_reject_empty_values(field, value):
    with pytest.raises(EvidenceValidationError):
        make_evidence(**{field: value})


@pytest.mark.parametrize(
    ("field", "limit"),
    [
        ("finding_code", 150),
        ("source_code", 100),
        ("entity", 500),
        ("description", 2000),
    ],
)
def test_required_string_fields_reject_values_over_limit(field, limit):
    with pytest.raises(EvidenceValidationError, match="en fazla"):
        make_evidence(**{field: "x" * (limit + 1)})


def test_required_string_fields_accept_values_at_limit():
    evidence = make_evidence(
        finding_code="f" * 150,
        entity="e" * 500,
        description="d" * 2000,
    )
    assert len(evidence.finding_code) == 150
    assert len(evidence.entity) == 500
    assert len(evidence.description) == 2000


# Source, severity ve datetime doğrulamaları

@pytest.mark.parametrize("source", ["unknown", "HTTP", "RDAP", "other"])
def test_evidence_rejects_unsupported_source(source):
    with pytest.raises(EvidenceValidationError, match="Desteklenmeyen"):
        make_evidence(source_code=source)


@pytest.mark.parametrize(
    "severity",
    ["", "unknown", "CRITICAL", "warning", None],
)
def test_evidence_rejects_invalid_severity(severity):
    with pytest.raises(EvidenceValidationError, match="severity"):
        make_evidence(severity=severity)


@pytest.mark.parametrize("field", ["observed_at", "collected_at"])
@pytest.mark.parametrize("value", ["2025-01-01", None, 123])
def test_datetime_fields_reject_non_datetime_values(field, value):
    with pytest.raises(EvidenceValidationError, match="datetime"):
        make_evidence(**{field: value})


@pytest.mark.parametrize("field", ["observed_at", "collected_at"])
def test_datetime_fields_reject_naive_datetime(field):
    value = datetime(2025, 1, 1)
    with pytest.raises(EvidenceValidationError, match="saat dilimi"):
        make_evidence(**{field: value})


def test_datetime_fields_accept_non_utc_timezone():
    offset = timezone(timedelta(hours=3))
    evidence = make_evidence(
        observed_at=datetime(2025, 1, 1, tzinfo=offset),
        collected_at=datetime(2025, 1, 2, tzinfo=offset),
    )
    assert evidence.observed_at.utcoffset() == timedelta(hours=3)


# Raw veri doğrulamaları

@pytest.mark.parametrize("raw", [None, [], (), "text", 123])
def test_raw_rejects_non_dictionary(raw):
    with pytest.raises(EvidenceValidationError, match="dictionary"):
        make_evidence(raw=raw)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_raw_rejects_non_finite_floats(value):
    with pytest.raises(EvidenceValidationError, match="NaN ve sonsuz"):
        make_evidence(raw={"value": value})


def test_raw_rejects_non_string_dictionary_keys():
    with pytest.raises(EvidenceValidationError, match="anahtarları metin"):
        make_evidence(raw={"nested": {1: "invalid"}})


def test_raw_rejects_unsupported_object_types():
    with pytest.raises(EvidenceValidationError, match="Desteklenmeyen veri türü"):
        make_evidence(raw={"value": object()})


def test_raw_rejects_string_over_maximum_length():
    with pytest.raises(EvidenceValidationError, match="Metin uzunluğu"):
        make_evidence(raw={"value": "x" * (MAX_STRING_LENGTH + 1)})


def test_raw_accepts_string_at_maximum_length():
    evidence = make_evidence(raw={"value": "x" * MAX_STRING_LENGTH})
    assert len(evidence.raw["value"]) == MAX_STRING_LENGTH


def test_raw_rejects_excessive_nesting():
    value = "end"
    for _ in range(MAX_RAW_DEPTH + 1):
        value = [value]

    with pytest.raises(EvidenceValidationError, match="derinliği aşıldı"):
        make_evidence(raw={"nested": value})


def test_raw_accepts_nesting_at_maximum_depth():
    value = "end"
    # Root dictionary ve nested anahtarı da derinliğe dahil.
    for _ in range(MAX_RAW_DEPTH - 2):
        value = [value]

    evidence = make_evidence(raw={"nested": value})
    assert evidence.raw == {"nested": value}


def test_raw_rejects_too_many_items():
    raw = {f"key_{i}": i for i in range(MAX_RAW_ITEMS)}
    with pytest.raises(EvidenceValidationError, match="öğe sayısını aşıyor"):
        make_evidence(raw=raw)


def test_raw_accepts_item_count_at_limit():
    raw = {f"key_{i}": i for i in range(MAX_RAW_ITEMS - 1)}
    evidence = make_evidence(raw=raw)
    assert len(evidence.raw) == MAX_RAW_ITEMS - 1


def test_raw_rejects_circular_dictionary_reference():
    raw = {}
    raw["self"] = raw
    with pytest.raises(EvidenceValidationError, match="Döngüsel"):
        make_evidence(raw=raw)


def test_raw_rejects_circular_list_reference():
    raw_list = []
    raw_list.append(raw_list)
    with pytest.raises(EvidenceValidationError, match="Döngüsel"):
        make_evidence(raw={"items": raw_list})


def test_raw_accepts_repeated_non_circular_reference():
    shared = {"value": 10}
    evidence = make_evidence(raw={"first": shared, "second": shared})
    assert evidence.raw["first"] == evidence.raw["second"]


def test_raw_accepts_supported_json_values():
    raw = {
        "none": None,
        "boolean": True,
        "integer": 42,
        "float": 3.14,
        "string": "valid",
        "list": [1, 2, 3],
        "tuple": ("a", "b"),
        "nested": {"key": "value"},
    }
    evidence = make_evidence(raw=raw)
    assert evidence.raw == raw


# Kopyalama ve immutable model davranışı

def test_evidence_deep_copies_input_raw():
    original = {"nested": {"value": 10}}
    evidence = make_evidence(raw=original)
    original["nested"]["value"] = 99
    assert evidence.raw["nested"]["value"] == 10


def test_to_dict_returns_independent_raw_copy():
    evidence = make_evidence()
    result = evidence.to_dict()
    result["raw"]["domain_age_days"] = 999
    assert evidence.raw["domain_age_days"] == 100


def test_to_dict_serializes_datetime_values():
    evidence = make_evidence()
    result = evidence.to_dict()
    assert result["observed_at"] == evidence.observed_at.isoformat()
    assert result["collected_at"] == evidence.collected_at.isoformat()


def test_to_row_matches_to_dict():
    evidence = make_evidence()
    assert evidence.to_row() == evidence.to_dict()


def test_to_json_returns_valid_sorted_unicode_json():
    evidence = make_evidence(
        entity="örnek.com",
        raw={"z": 1, "a": "değer"},
    )
    result = evidence.to_json()
    decoded = json.loads(result)

    assert decoded["entity"] == "örnek.com"
    assert decoded["raw"] == {"z": 1, "a": "değer"}
    assert "örnek.com" in result
    assert result.index('"a"') < result.index('"z"')


def test_evidence_is_frozen():
    evidence = make_evidence()
    with pytest.raises(AttributeError):
        evidence.entity = "changed.com"
