"""Reputation modülünün raw_data yapısı.

Alanlar common.envelope.RAW_DATA_TEMPLATES["reputation"] şablonuyla birebir aynıdır;
burada ek olarak alanların tipleri ve verdict değerleri doğrulanır.
"""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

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
