
"""Behavior modülünün ham veri yapısı.

Alanlar common.envelope.RAW_DATA_TEMPLATES["behavior"]
şablonuyla birebir uyumludur.
"""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class RedirectEntry(BaseModel):
    """Tek bir HTTP yönlendirme kaydı."""

    model_config = ConfigDict(
        extra="forbid",
        populate_by_name=True
    )

    source_url: str = Field(alias="from")
    status_code: int = Field(ge=100, le=599)
    destination_url: str = Field(alias="to")


class SecurityHeaders(BaseModel):
    """Web sitesinin güvenlik başlıkları."""

    model_config = ConfigDict(extra="forbid")

    hsts: Optional[str] = None
    csp: Optional[str] = None


class BehaviorRawData(BaseModel):
    """Behavior modülünün topladığı ham HTTP verileri."""

    model_config = ConfigDict(extra="forbid")

    status_code: Optional[int] = Field(
        default=None,
        ge=100,
        le=599
    )

    response_time_seconds: Optional[float] = Field(
        default=None,
        ge=0,
        allow_inf_nan=False,
    )

    https_enabled: Optional[bool] = None

    redirect_count: int = Field(
        default=0,
        ge=0
    )

    redirect_chain: list[RedirectEntry] = Field(
        default_factory=list
    )

    content_type: Optional[str] = None

    page_title: Optional[str] = None

    security_headers: SecurityHeaders = Field(
        default_factory=SecurityHeaders
    )


def validate_behavior_raw_data(data: dict) -> dict:
    """Ham Behavior verisini doğrular ve ortak şablonda döndürür."""

    return BehaviorRawData.model_validate(data).model_dump(
        by_alias=True
    )
