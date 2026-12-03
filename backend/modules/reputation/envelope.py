"""Ekibin ortak JSON veri standardı (schema_version 1.0).

Dört modül de aynı zarfı (envelope) kullanır; yalnızca raw_data içeriği
modüle özeldir. Bu dosyadaki alan adları ve kurallar ekip kararıdır:
yeni alan eklemeden önce ekipçe karar verilmelidir.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION = "1.0"
MODULE_NAME = "reputation"

CollectionStatus = Literal["success", "partial", "failed"]
ModuleName = Literal["domain", "infrastructure", "behavior", "reputation"]


def utc_now_iso() -> str:
    """UTC ISO 8601, örn. 2026-12-04T09:15:02Z"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_uuid() -> str:
    return str(uuid.uuid4())


class CollectionEnvelope(BaseModel):
    """Ortak JSON yapısı. extra='forbid': standartta olmayan alan eklenemez."""
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = SCHEMA_VERSION
    collection_id: str = Field(default_factory=new_uuid)
    assessment_id: str
    module: ModuleName
    target: str
    sources: list[str] = Field(default_factory=list)
    collected_at: str = Field(default_factory=utc_now_iso)
    collection_status: CollectionStatus
    raw_data: dict[str, Any]
    normalized_data: None = None      # bu aşamada her zaman null
    analysis_result: None = None      # bu aşamada her zaman null
    error: Optional[str] = None

    @field_validator("collection_id", "assessment_id")
    @classmethod
    def _must_be_uuid(cls, v: str) -> str:
        uuid.UUID(v)                  # geçersizse ValueError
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


# --- Reputation modülünün raw_data şablonu ---------------------------------

Verdict = Literal["malicious", "suspicious", "harmless", "unknown"]


class ReputationIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Optional[str] = None
    verdict: Optional[Verdict] = None
    threat_type: Optional[str] = None
    reference: Optional[str] = None


class ReputationRawData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicators: list[ReputationIndicator] = Field(default_factory=list)
    blacklist_matches: list[str] = Field(default_factory=list)
    phishing_indicators: list[str] = Field(default_factory=list)
    malware_indicators: list[str] = Field(default_factory=list)


def empty_reputation_raw_data() -> dict:
    return ReputationRawData().model_dump()
