"""Ortak JSON standardının (schema_version 1.0) kuralları."""
import uuid

import pytest
from pydantic import ValidationError

from modules.reputation.envelope import (CollectionEnvelope, ReputationRawData,
                                         empty_reputation_raw_data)

COMMON_FIELDS = [
    "schema_version", "collection_id", "assessment_id", "module", "target", "sources",
    "collected_at", "collection_status", "raw_data", "normalized_data",
    "analysis_result", "error",
]


def envelope(**over):
    data = dict(assessment_id=str(uuid.uuid4()), module="reputation", target="example.com",
                collection_status="success", raw_data=empty_reputation_raw_data())
    data.update(over)
    return CollectionEnvelope(**data)


def test_fields_exactly_match_team_standard():
    assert list(envelope().model_dump()) == COMMON_FIELDS


def test_defaults_follow_rules():
    d = envelope().model_dump()
    assert d["schema_version"] == "1.0"                 # kural 1
    uuid.UUID(d["collection_id"])                      # kural 2
    assert d["collected_at"].endswith("Z")             # kural 6
    assert d["normalized_data"] is None                # kural 9
    assert d["analysis_result"] is None                # kural 9
    assert d["error"] is None                          # kural 10


def test_collection_ids_are_unique():
    assert envelope().collection_id != envelope().collection_id


@pytest.mark.parametrize("field,value", [
    ("collection_status", "ok"),                       # kural 7
    ("schema_version", "2.0"),
    ("module", "reputasyon"),
    ("assessment_id", "123"),
    ("collected_at", "2026-12-04T10:00:00+03:00"),     # UTC değil
    ("normalized_data", {"x": 1}),
    ("analysis_result", {"score": 5}),
    ("target", "  "),
])
def test_invalid_values_rejected(field, value):
    with pytest.raises(ValidationError):
        envelope(**{field: value})


def test_extra_common_field_rejected():
    with pytest.raises(ValidationError):
        envelope(risk_score=10)


def test_reputation_raw_data_matches_template():
    assert empty_reputation_raw_data() == {
        "indicators": [], "blacklist_matches": [],
        "phishing_indicators": [], "malware_indicators": [],
    }


def test_indicator_has_only_template_fields():
    with pytest.raises(ValidationError):
        ReputationRawData(indicators=[{"provider": "x", "verdict": "malicious", "score": 3}])
    with pytest.raises(ValidationError):
        ReputationRawData(indicators=[{"provider": "x", "verdict": "kötü"}])
