"""Ortak JSON standardının (schema_version 1.0) kuralları - dört modül için geçerli."""
import json
import uuid

import pytest
from pydantic import ValidationError

from common.envelope import (MODULES, RAW_DATA_TEMPLATES, CollectionEnvelope,
                             empty_raw_data, save_record, validate_record)

COMMON_FIELDS = [
    "schema_version", "collection_id", "assessment_id", "module", "target", "sources",
    "collected_at", "collection_status", "raw_data", "normalized_data",
    "analysis_result", "error",
]


def envelope(**over):
    data = dict(assessment_id=str(uuid.uuid4()), module="reputation", target="example.com",
                collection_status="success", raw_data=empty_raw_data("reputation"))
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


@pytest.mark.parametrize("module", MODULES)
def test_all_four_modules_accepted(module):
    assert envelope(module=module, raw_data=empty_raw_data(module)).module == module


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


# --- raw_data şablonları: ekip mesajındaki hâliyle birebir ---------------------

def test_raw_data_templates_match_team_spec():
    assert RAW_DATA_TEMPLATES == {
        "domain": {
            "rdap": {"registration_date": None, "expiration_date": None,
                     "registrar": None, "domain_age_days": None},
            "dns": {"A": [], "AAAA": [], "NS": [], "MX": [], "TXT": []},
            "tls": {"issuer": None, "valid_from": None, "valid_to": None},
        },
        "infrastructure": {"ip_address": None, "asn": None, "organization": None,
                           "country": None, "network": None, "hosting_provider": None},
        "behavior": {"status_code": None, "response_time_seconds": None, "https_enabled": None,
                     "redirect_count": 0, "redirect_chain": [], "content_type": None,
                     "page_title": None, "security_headers": {"hsts": None, "csp": None}},
        "reputation": {"indicators": [], "blacklist_matches": [],
                       "phishing_indicators": [], "malware_indicators": []},
    }


def test_empty_raw_data_is_independent_copy():
    a = empty_raw_data("domain")
    a["dns"]["A"].append("1.2.3.4")
    assert empty_raw_data("domain")["dns"]["A"] == []


def test_empty_raw_data_unknown_module():
    with pytest.raises(ValueError):
        empty_raw_data("dns")


# --- kaydetme -----------------------------------------------------------------

def test_save_record_default_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    rec = envelope(module="domain", raw_data=empty_raw_data("domain")).model_dump()
    path = save_record(rec)
    assert path.resolve() == (tmp_path / "data" / "domain" / f"{rec['collection_id']}.json").resolve()
    assert json.loads(path.read_text(encoding="utf-8")) == rec


def test_save_record_rejects_invalid(tmp_path):
    rec = envelope().model_dump()
    rec["collection_status"] = "done"
    with pytest.raises(ValidationError):
        save_record(rec, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_validate_record_roundtrip():
    rec = envelope().model_dump()
    assert validate_record(rec) == rec
