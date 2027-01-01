"""Reputation modülüne ait kanıt veri modelleri."""

from __future__ import annotations

from datetime import datetime, timezone
from types import MappingProxyType
from typing import Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from common.envelope import CollectionStatus

from ..raw_data import Verdict


IndicatorCategory = Literal[
    "blacklist",
    "phishing",
    "malware",
]


EvidenceValueType = Literal[
    "url",
    "target",
    "pulse_name",
    "malware_family",
    "blacklist_name",
    "provider_match",
]


# Her gösterge kategorisi için izin verilen değer türleri.
ALLOWED_VALUE_TYPES = MappingProxyType({
    "phishing": frozenset({
        "url",
        "target",
        "pulse_name",
    }),
    "malware": frozenset({
        "url",
        "target",
        "malware_family",
    }),
    "blacklist": frozenset({
        "blacklist_name",
        "provider_match",
    }),
})


class EvidenceObservation(BaseModel):
    """
    Bir sağlayıcı tarafından bildirilen güvenlik
    göstergesini ve kaynak ilişkisini temsil eder.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
    )

    scope: Literal[
        "exact_domain", "exact_ip", "exact_url", "hosted_content",
        "related_indicator", "campaign_context", "unknown",
    ] = "unknown"
    activity: Literal["online", "offline", "unknown"] = "unknown"
    last_seen: AwareDatetime | None = None

    @field_validator("last_seen")
    @classmethod
    def utc_seen(cls, value: datetime | None) -> datetime | None:
        return value.astimezone(timezone.utc) if value else None

    provider: str = Field(
        min_length=1,
        description="Göstergeyi bildiren sağlayıcı.",
    )

    indicator_category: IndicatorCategory = Field(
        description="Güvenlik göstergesinin kategorisi.",
    )

    value: str = Field(
        min_length=1,
        description="Sağlayıcı tarafından bildirilen değer.",
    )

    value_type: EvidenceValueType = Field(
        description="Gösterge değerinin anlamsal türü.",
    )

    @field_validator("provider")
    @classmethod
    def normalize_provider(
        cls,
        value: str,
    ) -> str:
        """Sağlayıcı adını küçük harfe dönüştürür."""

        return value.lower()

    @model_validator(mode="after")
    def validate_category_and_value_type(
        self,
    ) -> EvidenceObservation:
        """
        Gösterge kategorisi ile değer türünün
        birbiriyle uyumlu olduğunu doğrular.
        """

        allowed_types = ALLOWED_VALUE_TYPES[
            self.indicator_category
        ]

        if self.value_type not in allowed_types:
            raise ValueError(
                f"Invalid value type {self.value_type!r} "
                f"for category {self.indicator_category!r}."
            )

        return self




class ProviderEvidence(BaseModel):
    """
    Tek bir Reputation sağlayıcısının güvenlik kararını
    ve bu kararla ilişkili kanıtları temsil eder.

    Sağlayıcı ile gösterge arasındaki kaynak
    ilişkisinin korunmasını sağlar.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
    )

    provider: str = Field(
        min_length=1,
        description="Kanıtı sağlayan veri kaynağı.",
    )

    verdict: Verdict = Field(
        description="Sağlayıcının güvenlik kararı.",
    )

    threat_type: str | None = Field(
        default=None,
        description="Sağlayıcının bildirdiği tehdit türü.",
    )

    reference: str | None = Field(
        default=None,
        description="Sağlayıcının sunduğu kaynak referansı.",
    )

    observations: tuple[EvidenceObservation, ...] = Field(
        default_factory=tuple,
        description="Sağlayıcıya ait güvenlik göstergeleri.",
    )

    @field_validator("provider")
    @classmethod
    def normalize_provider(
        cls,
        value: str,
    ) -> str:
        """Sağlayıcı adını standart hale getirir."""

        return value.lower()

    @model_validator(mode="after")
    def validate_observations(
        self,
    ) -> ProviderEvidence:
        """
        Göstergelerin doğru sağlayıcıya ait olduğunu
        ve mükerrer kayıt içermediğini doğrular.
        """

        seen: set[EvidenceObservation] = set()

        for observation in self.observations:

            # Yanlış sağlayıcı ilişkilendirmesini engelle.
            if observation.provider != self.provider:
                raise ValueError(
                    "Observation provider must match "
                    "the evidence provider."
                )

            # İçeriği aynı olan kanıtların tekrarını engelle.
            if observation in seen:
                raise ValueError(
                    "Duplicate evidence observations "
                    "are not allowed."
                )

            seen.add(observation)

        return self



ProvenanceStatus = Literal[
    "complete",
    "partial",
    "unavailable",
]


class ReputationEvidenceContext(BaseModel):
    """
    Belirli bir Reputation veri toplama işlemine ait
    sağlayıcı kararlarını ve kanıtları bir araya getirir.

    Orijinal değerlendirme ve veri toplama kimliklerini
    korur. Yeni kimlik veya gözlem zamanı üretmez.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
    )

    assessment_id: UUID = Field(
        description="Ortak değerlendirme kimliği.",
    )

    collection_id: UUID = Field(
        description="Reputation veri toplama kimliği.",
    )

    entity: str = Field(
        min_length=1,
        description="Analiz edilen orijinal hedef.",
    )

    observed_at: AwareDatetime = Field(
        description="Verinin gerçek toplanma zamanı.",
    )

    collection_status: CollectionStatus = Field(
        description="Veri toplama işleminin durumu.",
    )

    provenance_status: ProvenanceStatus = Field(
        description="Kanıt ve kaynak ilişkilerinin durumu.",
    )

    providers: tuple[ProviderEvidence, ...] = Field(
        default_factory=tuple,
        description="Doğrulanmış sağlayıcı kanıtları.",
    )

    @field_validator("observed_at")
    @classmethod
    def normalize_observation_time(
        cls,
        value: datetime,
    ) -> datetime:
        """Gözlem zamanını UTC formatına dönüştürür."""

        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def validate_collection_consistency(
        self,
    ) -> ReputationEvidenceContext:
        """
        Veri toplama durumu ile kanıt kaynağı
        bilgilerinin tutarlılığını doğrular.
        """

        # Başarısız toplama işlemi kanıt içeremez.
        if self.collection_status == "failed":

            if self.providers:
                raise ValueError(
                    "Failed collections cannot contain "
                    "provider evidence."
                )

            if self.provenance_status != "unavailable":
                raise ValueError(
                    "Failed collections require "
                    "unavailable provenance."
                )

        # Kaynak ilişkileri doğrulanamıyorsa
        # sağlayıcı kanıtı bulunmamalıdır.
        if self.provenance_status == "unavailable":
            if self.providers:
                raise ValueError(
                    "Unavailable provenance cannot contain "
                    "provider evidence."
                )

        # Tam veya kısmi kaynak bilgisi için
        # en az bir sağlayıcı gereklidir.
        elif not self.providers:
            raise ValueError(
                "Complete or partial provenance requires "
                "at least one provider."
            )

        return self

    @model_validator(mode="after")
    def validate_unique_providers(
        self,
    ) -> ReputationEvidenceContext:
        """
        Aynı sağlayıcının birden fazla kez
        kaydedilmesini engeller.
        """

        seen_providers: set[str] = set()

        for evidence in self.providers:
            provider = evidence.provider

            if provider in seen_providers:
                raise ValueError(
                    f"Duplicate provider evidence: {provider}"
                )

            seen_providers.add(provider)

        return self