"""Behavior sonuçlarının kalıcı kayıt sözleşmesi. API yanıtından bağımsızdır."""

from __future__ import annotations

from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator

from common.envelope import CollectionStatus
from modules.behavior.analysis import RULES, Category, Severity
from modules.behavior.confidence import ConfidenceScore, Coverage
from modules.behavior.scoring import RiskPoints, RiskScore, score_v1
from modules.behavior.targets import BLOCKED_HOSTNAMES, BLOCKED_SUFFIXES, normalize_host

TargetType = Literal["domain", "url", "ip"]
REDACTED = "[redacted]"
_RULE_CODES = frozenset(rule.code for rule in RULES)


def _known_rule(code: str) -> str:
    if code not in _RULE_CODES:
        raise ValueError("Bilinmeyen Behavior kuralı")
    return code


RuleCode = Annotated[str, AfterValidator(_known_rule)]


def storage_target(value: str) -> tuple[str, TargetType, str]:
    """DNS sorgulamadan yalnızca genel host ve varsa HTTP(S) şemasını korur."""
    raw = value.strip()
    if not raw or "\\" in raw or any(ord(c) < 32 for c in raw):
        raise ValueError("Geçersiz hedef")
    try:
        address = ip_address(raw)
    except ValueError:
        address = None
    if address is not None:
        if not address.is_global or "%" in raw:
            raise ValueError("Genel olmayan IP")
        return str(address), "ip", str(address)

    explicit = "://" in raw
    parts = urlsplit(raw if explicit else "https://" + raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("Geçersiz HTTP hedefi")
    if parts.port not in (None, 443 if parts.scheme == "https" else 80):
        raise ValueError("Geçersiz port")
    host = normalize_host(parts.hostname)
    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
        raise ValueError("Yerel hedef")
    try:
        address = ip_address(host)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise ValueError("Genel olmayan IP")
    if not explicit and not any(c in raw for c in "/?#@:"):
        return host, "ip" if address else "domain", host
    authority = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{authority}", "url", host


class _RecordModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, allow_inf_nan=False, hide_input_in_errors=True,
        revalidate_instances="always",
    )


class BehaviorObservation(_RecordModel):
    model_config = ConfigDict(strict=True)

    status_code: int | None = Field(ge=100, le=599)
    response_time_seconds: float | None = Field(ge=0)
    https_enabled: bool | None
    redirect_count: int = Field(ge=0)


class BehaviorDerivedFeatures(_RecordModel):
    model_config = ConfigDict(strict=True)

    http_status_class: str | None = Field(pattern=r"^[1-5]xx$")
    is_http_error: bool | None
    is_html_content: bool | None
    has_page_title: bool | None
    has_hsts: bool | None
    has_csp: bool | None
    security_header_count: int | None = Field(ge=0, le=2)
    has_redirects: bool | None
    has_https_downgrade: bool | None


class BehaviorFindingSnapshot(_RecordModel):
    """Serbest metin, entity, basis değerleri ve yönlendirme ayrıntıları saklanmaz."""

    model_config = ConfigDict(strict=True)

    code: RuleCode
    category: Category
    severity: Severity
    is_anomaly: bool


class BehaviorResultRecord(_RecordModel):
    """behavior_results ekleme satırı. created_at kayıt sırasında DB tarafından atanır."""

    analysis_id: UUID
    assessment_id: UUID
    collection_id: UUID
    target: str
    target_type: TargetType
    host: str
    source_id: UUID | None = None
    collection_status: CollectionStatus
    collection_error: Literal["collection_failed", "collection_partial"] | None
    observation: BehaviorObservation
    derived_features: BehaviorDerivedFeatures
    rules_version: str = Field(pattern=r"^[0-9]+(\.[0-9]+)*$", max_length=32)
    rules_evaluated: tuple[RuleCode, ...]
    findings_snapshot: tuple[BehaviorFindingSnapshot, ...]
    confidence_score: ConfidenceScore | None = None
    confidence_checks: Coverage | None = None
    risk_score: RiskScore | None = None
    risk_contributions: dict[RuleCode, RiskPoints] | None = None
    score_model_version: Literal["1.0"] | None = None
    schema_version: Literal["1.0"] = "1.0"
    observed_at: datetime
    analyzed_at: datetime

    @field_validator("observed_at", "analyzed_at")
    @classmethod
    def require_utc(cls, value: datetime) -> datetime:
        if value.utcoffset() != timedelta(0):
            raise ValueError("Kayıt zamanları UTC olmalı")
        return value

    @model_validator(mode="after")
    def validate_record(self) -> Self:
        if len({self.analysis_id, self.assessment_id, self.collection_id}) != 3:
            raise ValueError("Analiz, değerlendirme ve toplama kimlikleri farklı olmalı")
        if self.target == REDACTED:
            if self.host != REDACTED or self.collection_status != "failed":
                raise ValueError("Yalnızca başarısız bir hedef gizlenebilir")
        elif storage_target(self.target) != (self.target, self.target_type, self.host):
            raise ValueError("Hedef güvenli kayıt biçiminde değil")
        expected_error = None if self.collection_status == "success" else f"collection_{self.collection_status}"
        if self.collection_error != expected_error:
            raise ValueError("Toplama durumu ve hata kodu tutarsız")
        if self.analyzed_at < self.observed_at:
            raise ValueError("Analiz gözlemden önce olamaz")
        codes = [finding.code for finding in self.findings_snapshot]
        if len(set(self.rules_evaluated)) != len(self.rules_evaluated) or len(set(codes)) != len(codes):
            raise ValueError("Tekrarlanan kural veya bulgu kodu")
        if not set(codes).issubset(self.rules_evaluated):
            raise ValueError("Bulgu değerlendirilen kurallar arasında olmalı")
        if self.confidence_checks is not None:
            checks = self.confidence_checks
            if (checks.score != self.confidence_score
                    or checks.response != (self.observation.status_code is not None and self.collection_status != "failed")
                    or checks.complete != (checks.response and self.collection_status == "success")
                    or checks.timing != (checks.response and self.observation.response_time_seconds is not None)
                    or checks.protocol != (checks.response and self.observation.https_enabled is not None)
                    or checks.hsts != (self.derived_features.has_hsts is not None)
                    or checks.csp != (self.derived_features.has_csp is not None)):
                raise ValueError("Inconsistent HTTP coverage")
        elif self.confidence_score is not None:
            raise ValueError("Missing HTTP coverage")
        if self.score_model_version is None:
            if self.risk_score is not None or self.risk_contributions is not None:
                raise ValueError("Sürümsüz eski kayıtta risk alanları boş olmalı")
            return self

        # Validate against the stored version. Never replace persisted values on read.
        if self.risk_score is not None and (
            self.observation.status_code is None or self.observation.https_enabled is None
        ):
            raise ValueError("Eksik gözleme risk puanı verilemez")
        expected = score_v1(self.collection_status, set(codes), self.derived_features.is_html_content)
        if (self.risk_score, self.risk_contributions) != expected:
            raise ValueError("Risk puanı veya katkılar kayıtlı bulgularla uyumsuz")
        return self

    def to_row(self) -> dict[str, Any]:
        """UUID ve zamanları metne, tuple alanlarını JSON dizilerine dönüştürür."""
        return self.model_dump(mode="json")
