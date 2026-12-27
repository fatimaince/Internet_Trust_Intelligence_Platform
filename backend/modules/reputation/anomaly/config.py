"""Reputation anomali tespiti yapılandırması."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class AnomalyConfig(BaseModel):
    """
    Reputation anomali tespitinde kullanılan
    eşik değerlerini ve geçmiş kayıt sınırlarını tanımlar.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        validate_default=True,
    )

    max_baseline_age_days: int = Field(
        default=30,
        ge=1,
        description=(
            "Referans alınabilecek geçmiş kayıtların "
            "maksimum yaşı (gün)."
        ),
    )

    history_limit: int = Field(
        default=5,
        ge=1,
        description=(
            "İncelenecek maksimum geçmiş kayıt sayısı."
        ),
    )

    min_common_providers: int = Field(
        default=2,
        ge=1,
        description=(
            "Oran karşılaştırması için gereken minimum "
            "ortak sağlayıcı sayısı."
        ),
    )

    malicious_ratio_spike: float = Field(
        default=0.50,
        gt=0.0,
        le=1.0,
        allow_inf_nan=False,
        description=(
            "Zararlı karar oranındaki minimum mutlak artış."
        ),
    )