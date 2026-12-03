"""Ekibin ortak JSON veri standardı (schema_version 1.0).

DÖRT MODÜL DE BU DOSYAYI KULLANIR. Kendi modülünüze kopyalamayın; buradan
import edin. Böylece standart tek yerde tanımlı kalır.

    from common.envelope import CollectionEnvelope, empty_raw_data, new_uuid, save_record

    record = CollectionEnvelope(
        assessment_id=assessment_id,
        module="domain",
        target="example.com",
        sources=["rdap", "dns"],
        collection_status="success",
        raw_data=raw_data,              # empty_raw_data("domain") şablonundan doldurulur
    ).model_dump()
    save_record(record)                 # -> data/domain/<collection_id>.json

Bu dosyadaki alanlar ve şablonlar ekip kararıdır. Değiştirmeden ya da yeni alan
eklemeden önce ekipçe karar verin.
"""
from __future__ import annotations

import copy
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION = "1.0"

ModuleName = Literal["domain", "infrastructure", "behavior", "reputation"]
CollectionStatus = Literal["success", "partial", "failed"]
MODULES: tuple[str, ...] = ("domain", "infrastructure", "behavior", "reputation")


def utc_now_iso() -> str:
    """UTC ISO 8601, örn. 2026-12-04T09:15:02Z"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_uuid() -> str:
    return str(uuid.uuid4())


class CollectionEnvelope(BaseModel):
    """Ortak JSON yapısı. extra='forbid': standartta olmayan alan eklenemez."""
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = SCHEMA_VERSION      # kural 1
    collection_id: str = Field(default_factory=new_uuid)  # kural 2
    assessment_id: str
    module: ModuleName                                    # kural 3
    target: str                                           # kural 4
    sources: list[str] = Field(default_factory=list)      # kural 5
    collected_at: str = Field(default_factory=utc_now_iso)  # kural 6
    collection_status: CollectionStatus                   # kural 7
    raw_data: dict[str, Any]                              # kural 8
    normalized_data: None = None                          # kural 9: bu aşamada null
    analysis_result: None = None                          # kural 9: bu aşamada null
    error: Optional[str] = None                           # kural 10

    @field_validator("collection_id", "assessment_id")
    @classmethod
    def _must_be_uuid(cls, v: str) -> str:
        uuid.UUID(v)                                      # geçersizse ValueError
        return v

    @field_validator("collected_at")
    @classmethod
    def _must_be_utc_iso(cls, v: str) -> str:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
        if dt.utcoffset() is None or dt.utcoffset().total_seconds() != 0:
            raise ValueError("collected_at UTC olmalı")
        return v

    @field_validator("target")
    @classmethod
    def _target_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("target boş olamaz")
        return v


# --- Modüllere göre raw_data başlangıç şablonları (ekip kararı) ------------------

RAW_DATA_TEMPLATES: dict[str, dict[str, Any]] = {
    "domain": {
        "rdap": {
            "registration_date": None,
            "expiration_date": None,
            "registrar": None,
            "domain_age_days": None,
        },
        "dns": {"A": [], "AAAA": [], "NS": [], "MX": [], "TXT": []},
        "tls": {"issuer": None, "valid_from": None, "valid_to": None},
    },
    "infrastructure": {
        "ip_address": None,
        "asn": None,
        "organization": None,
        "country": None,
        "network": None,
        "hosting_provider": None,
    },
    "behavior": {
        "status_code": None,
        "response_time_seconds": None,
        "https_enabled": None,
        "redirect_count": 0,
        "redirect_chain": [],
        "content_type": None,
        "page_title": None,
        "security_headers": {"hsts": None, "csp": None},
    },
    "reputation": {
        "indicators": [],
        "blacklist_matches": [],
        "phishing_indicators": [],
        "malware_indicators": [],
    },
}


def empty_raw_data(module: str) -> dict[str, Any]:
    """Modülün boş raw_data şablonunun bağımsız bir kopyası."""
    if module not in RAW_DATA_TEMPLATES:
        raise ValueError(f"bilinmeyen modül: {module} (seçenekler: {', '.join(MODULES)})")
    return copy.deepcopy(RAW_DATA_TEMPLATES[module])


def validate_record(record: dict) -> dict:
    """Bir kaydı ortak standarda göre doğrular; geçersizse pydantic.ValidationError."""
    return CollectionEnvelope(**record).model_dump()


def save_record(record: dict, folder: Union[str, Path, None] = None) -> Path:
    """Kaydı doğrulayıp data/<module>/<collection_id>.json olarak yazar."""
    record = validate_record(record)
    folder = Path(folder) if folder is not None else Path("data") / record["module"]
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{record['collection_id']}.json"
    path.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    return path
