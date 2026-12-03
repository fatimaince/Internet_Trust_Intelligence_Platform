"""Reputation modülünün raw_data modeli ortak şablonla uyumlu mu?"""
import pytest
from pydantic import ValidationError

from common.envelope import RAW_DATA_TEMPLATES
from modules.reputation.raw_data import ReputationRawData


def test_model_matches_common_template():
    assert ReputationRawData().model_dump() == RAW_DATA_TEMPLATES["reputation"]


def test_indicator_fields_match_team_spec():
    raw = ReputationRawData(indicators=[{"provider": "urlhaus", "verdict": "unknown"}])
    assert list(raw.model_dump()["indicators"][0]) == ["provider", "verdict", "threat_type", "reference"]


def test_indicator_has_only_template_fields():
    with pytest.raises(ValidationError):
        ReputationRawData(indicators=[{"provider": "x", "verdict": "malicious", "score": 3}])


def test_verdict_values_restricted():
    with pytest.raises(ValidationError):
        ReputationRawData(indicators=[{"provider": "x", "verdict": "kötü"}])


def test_extra_raw_data_field_rejected():
    with pytest.raises(ValidationError):
        ReputationRawData(risk_score=5)
