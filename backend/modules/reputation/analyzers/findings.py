"""Reputation modülüne özgü risk bulgusu modelleri."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal, Self
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from app.schemas.integration import Finding
from common.envelope import CollectionStatus


# Reputation modülünde desteklenen bulgu kategorileri.
FindingCategory = Literal[
    "indicator",
    "data_quality",
    "anomaly",
]


class ReputationFinding(Finding):
    """
    Reputation analizleri sonucunda üretilen risk bulgusu.

    Ortak Finding modelini genişletir.
    Ortak entegrasyon alanlarını ve evidence yapısını korur.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    # Reputation modülüne özgü alanlar.
    category: FindingCategory

    entity: str = Field(
        min_length=1,
        description="Analiz edilen domain, URL veya IP adresi.",
    )

    providers: list[str] = Field(
        default_factory=list,
        description="Bulguyu destekleyen veri kaynakları.",
    )

    basis: dict[str, Any] = Field(
        default_factory=dict,
        description="Bulgunun dayandığı özellikler ve değerleri.",
    )

    @field_validator("code")
    @classmethod
    def validate_code(cls, value: str) -> str:
        """Reputation bulgu kodlarının REP_ ile başlamasını sağlar."""

        if not value.startswith("REP_"):
            raise ValueError(
                "Reputation finding code must start with REP_."
            )

        if not value[4:].strip():
            raise ValueError(
                "Finding code must contain a rule name."
            )

        return value

    @field_validator("title", "rationale")
    @classmethod
    def validate_required_text(cls, value: str) -> str:
        """Boş başlık ve gerekçe değerlerini reddeder."""

        if not value.strip():
            raise ValueError(
                "Finding title and rationale cannot be empty."
            )

        return value

class ReputationAnalysis(BaseModel):
    """
    Reputation modülünün analiz sonuçlarını tutar.

    Risk bulgularını, değerlendirme kimliklerini ve
    analiz sırasında kullanılan kural bilgilerini korur.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    assessment_id: UUID = Field(
        description="Ortak değerlendirme kimliği.",
    )

    collection_id: UUID = Field(
        description="Analiz edilen veri toplama kaydının kimliği.",
    )

    entity: str = Field(
        min_length=1,
        description="Analiz edilen domain, URL veya IP adresi.",
    )

    collection_status: CollectionStatus = Field(
        description="Veri toplama işleminin durumu.",
    )

    analyzed_at: AwareDatetime = Field(
        description="Analizin gerçekleştirildiği zaman.",
    )

    rules_version: str = Field(
        min_length=1,
        description="Analiz kurallarının sürümü.",
    )

    rules_evaluated: list[str] = Field(
        default_factory=list,
        description="Analiz sırasında çalıştırılan kurallar.",
    )

    findings: list[ReputationFinding] = Field(
        default_factory=list,
        description="Tespit edilen Reputation bulguları.",
    )

    @field_validator("analyzed_at")
    @classmethod
    def normalize_analysis_time(
        cls,
        value: datetime,
    ) -> datetime:
        """Analiz zamanını UTC formatına dönüştürür."""

        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def validate_finding_entities(self) -> Self:
        """
        Bütün bulguların aynı hedefe ait olduğunu doğrular.
        """

        for finding in self.findings:
            if finding.entity != self.entity:
                raise ValueError(
                    "Finding entity must match analysis entity."
                )

        return self