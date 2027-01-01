"""Açıklanabilir Behavior analiz kuralları ve sonuç modeli."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Literal, Mapping
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from common.envelope import CollectionEnvelope
from .feature_engineering import engineer_behavior_features
from .normalization import BehaviorNormalizedData, normalize_behavior_data

RULES_VERSION = "1.2"

Severity = Literal["info", "low", "medium", "high", "critical"]
Category = Literal["data_quality", "characteristic", "indicator", "anomaly"]


def _validate_finite_float_values(value: Any, *, path: str) -> None:
    """Nested finding values must not contain NaN or infinities."""

    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{path} sonlu olmayan float içeremez")
        return

    if isinstance(value, Mapping):
        for key, nested_value in value.items():
            _validate_finite_float_values(
                nested_value,
                path=f"{path}.{key}",
            )
        return

    if isinstance(value, (list, tuple)):
        for index, nested_value in enumerate(value):
            _validate_finite_float_values(
                nested_value,
                path=f"{path}[{index}]",
            )


@dataclass(frozen=True)
class RuleContext:
    """Bir kuralın erişebileceği temiz veri ve feature değerleri."""

    cleaned_data: Mapping[str, Any]
    features: Mapping[str, Any]

    def value(self, name: str) -> Any:
        return self.features[name]

    def basis(self, *names: str) -> list[dict[str, Any]]:
        return [
            {"feature": name, "value": self.value(name)}
            for name in names
        ]


@dataclass
class Outcome:
    """Bir kural tetiklendiğinde üretilen açıklama ve dayanaklar."""

    rationale: str
    basis: list[dict[str, Any]] = field(default_factory=list)
    affected: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Rule:
    code: str
    title: str
    category: Category
    severity: Severity
    description: str
    evaluate: Callable[[RuleContext], Outcome | None]


class BehaviorFinding(BaseModel):
    """Tek bir Behavior kuralının açıklanabilir sonucu."""

    model_config = ConfigDict(extra="forbid")

    code: str
    title: str
    category: Category
    severity: Severity
    rationale: str
    entity: str
    affected: list[str] = Field(default_factory=list)
    basis: list[dict[str, Any]] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
    is_anomaly: bool = False

    @field_validator("basis", "details")
    @classmethod
    def _nested_float_values_must_be_finite(cls, value: Any) -> Any:
        _validate_finite_float_values(value, path="finding")
        return value


class BehaviorAnalysis(BaseModel):
    """Behavior modülüne ait bağımsız analiz sonucu."""

    model_config = ConfigDict(extra="forbid")

    target: str
    observed_at: datetime
    analyzed_at: datetime
    rules_version: str
    rules_evaluated: list[str]
    findings: list[BehaviorFinding] = Field(default_factory=list)

    @field_validator("target")
    @classmethod
    def _target_must_not_be_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("target boş olamaz")
        return value

    @field_validator("observed_at", "analyzed_at")
    @classmethod
    def _timestamps_must_be_utc(cls, value: datetime) -> datetime:
        if value.utcoffset() is None or value.utcoffset().total_seconds() != 0:
            raise ValueError("analiz zamanları UTC olmalı")
        return value

    def to_dict(self) -> dict[str, Any]:
        """UTC zamanları ISO 8601 metnine çeviren JSON uyumlu dict üretir."""

        _validate_finite_float_values(
            self.model_dump(mode="python"),
            path="analysis",
        )
        return self.model_dump(mode="json")

    def to_json(self) -> str:
        """Analiz sonucunu JSON metnine deterministik alan sırasıyla yazar."""

        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )


class BehaviorAnalysisRecord(BaseModel):
    """Analysis ile ortak envelope kimliklerini ayrı taşıyan adapter modeli."""

    model_config = ConfigDict(extra="forbid")

    collection_id: str
    assessment_id: str
    analysis: BehaviorAnalysis

    @field_validator("collection_id", "assessment_id")
    @classmethod
    def _ids_must_be_uuids(cls, value: str) -> str:
        try:
            UUID(value)
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("collection_id ve assessment_id UUID olmalı") from exc
        return value

    def to_dict(self) -> dict[str, Any]:
        """Kimlikleri ve analiz sonucunu JSON uyumlu biçimde döndürür."""

        _validate_finite_float_values(
            self.model_dump(mode="python"),
            path="analysis_record",
        )
        return self.model_dump(mode="json")

    def to_json(self) -> str:
        """Taşıma kaydını JSON metnine serialize eder."""

        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )


def _http_status(ctx: RuleContext) -> Outcome | None:
    status_code = ctx.value("status_code")
    if status_code is None:
        return None

    status_class = ctx.value("http_status_class")
    if status_class == "2xx":
        rationale = (
            f"Son HTTP yanıtı {status_code} ({status_class}) durum kodunu döndürdü. "
            "Bu yalnızca yanıt sınıfını açıklar; tek başına sitenin güvenilirliğini göstermez."
        )
    elif status_code in (403, 503):
        meaning = "erişim reddedildi" if status_code == 403 else "hizmet geçici olarak kullanılamıyor"
        rationale = (
            f"HTTP {status_code} ({status_class}) · {meaning}. Yalnızca alınan hata yanıtı "
            "değerlendirildi. Normal sayfanın içeriği ve başlıkları farklı olabilir."
        )
    elif status_class in {"4xx", "5xx"}:
        rationale = (
            f"Son HTTP yanıtı {status_code} ({status_class}) durum kodunu döndürdü. "
            "Bu uygulama veya istek sonucudur; tek başına kötü niyet göstergesi değildir."
        )
    else:
        rationale = (
            f"Son HTTP yanıtı {status_code} ({status_class}) durum kodunu döndürdü. "
            "Bu durum kodu sınıfı tek başına güvenilirlik sonucu vermez."
        )

    return Outcome(
        rationale=rationale,
        basis=ctx.basis("status_code", "http_status_class", "is_http_error"),
    )


def _no_http_response(ctx: RuleContext) -> Outcome | None:
    if ctx.value("status_code") is not None:
        return None
    return Outcome(
        "HTTP durum kodu alınamadı. HTTP yanıtına bağlı göstergeler değerlendirilemez; "
        "eksik yanıt olumsuz site sonucu veya kötü niyet kanıtı değildir.",
        basis=ctx.basis(
            "status_code", "response_time_seconds", "uses_https", "has_redirects"
        ),
    )


def _https_used(ctx: RuleContext) -> Outcome | None:
    if ctx.value("status_code") is None or ctx.value("uses_https") is not True:
        return None
    return Outcome(
        "Son HTTP yanıtı HTTPS URL üzerinden alındı. Bu aktarım şeması bilgisidir; "
        "tek başına sitenin genel güvenilirliğini kanıtlamaz.",
        basis=ctx.basis("uses_https", "status_code"),
    )


def _https_not_used(ctx: RuleContext) -> Outcome | None:
    if ctx.value("status_code") is None or ctx.value("uses_https") is not False:
        return None
    return Outcome(
        "Son HTTP yanıtı şifrelenmemiş HTTP üzerinden alındı. Bu aktarımın "
        "gizlilik ve bütünlük korumasını azaltır; tek başına kötü niyet göstergesi değildir.",
        basis=ctx.basis("uses_https", "status_code"),
    )


def _hsts_effective(ctx: RuleContext) -> Outcome | None:
    if ctx.value("status_code") is None or ctx.value("has_hsts") is not True:
        return None
    return Outcome(
        "HTTPS yanıtında pozitif max-age içeren HSTS başlığı gözlendi. "
        "Bu, tarayıcıların HSTS politikasını öğrenebildiğini gösterir; genel güvenilirlik hükmü değildir.",
        basis=ctx.basis("uses_https", "has_hsts", "hsts_header"),
    )


def _hsts_not_effective(ctx: RuleContext) -> Outcome | None:
    if ctx.value("status_code") is None or ctx.value("has_hsts") is not False:
        return None

    header = ctx.value("hsts_header")
    if ctx.value("uses_https") is False:
        reason = (
            "Yanıt HTTP üzerinden alındı; HTTP yanıtında gönderilen HSTS başlığı "
            "etkin koruma sağlamaz."
        )
    elif header:
        reason = (
            "HSTS başlığı gözlendi ancak etkin pozitif max-age değeri yok; "
            "örneğin max-age=0 politikayı devre dışı bırakır."
        )
    else:
        reason = "HTTPS yanıtında etkin bir HSTS başlığı gözlenmedi."

    return Outcome(
        reason + " HSTS eksikliği tek başına kötü niyet kanıtı değildir.",
        basis=ctx.basis("uses_https", "has_hsts", "hsts_header"),
    )


def _hsts_unassessable(ctx: RuleContext) -> Outcome | None:
    if ctx.value("status_code") is None or ctx.value("has_hsts") is not None:
        return None
    return Outcome(
        "HTTP yanıtı alındı ancak HTTPS bilgisi eksik olduğu için HSTS etkinliği "
        "belirlenemedi. Eksik bilgi etkin ya da etkisiz koruma olarak yorumlanmadı.",
        basis=ctx.basis("status_code", "uses_https", "hsts_header", "has_hsts"),
    )


def _csp_present(ctx: RuleContext) -> Outcome | None:
    if ctx.value("status_code") is None or ctx.value("has_csp") is not True:
        return None
    return Outcome(
        "HTTP yanıtında Content-Security-Policy başlığı gözlendi. Başlığın varlığı "
        "politikanın niteliğini tek başına doğrulamaz.",
        basis=ctx.basis("has_csp", "csp_header"),
    )


def _csp_missing(ctx: RuleContext) -> Outcome | None:
    if ctx.value("status_code") is None or ctx.value("has_csp") is not False:
        return None
    return Outcome(
        "HTTP yanıtında Content-Security-Policy başlığı gözlenmedi. HTML meta etiketiyle "
        "tanımlanmış bir politika bu kontrolde değerlendirilmez. Bu sonuç tek başına kötü niyet kanıtı değildir.",
        basis=ctx.basis("has_csp", "csp_header"),
    )


def _content_type_missing(ctx: RuleContext) -> Outcome | None:
    if ctx.value("status_code") is None or ctx.value("content_type") is not None:
        return None
    return Outcome(
        "HTTP yanıtında Content-Type değeri bulunmadı. İçerik türü tahmin edilmedi; "
        "sayfa içeriği sınıflandırması bu nedenle sınırlıdır.",
        basis=ctx.basis("status_code", "content_type", "is_html_content"),
    )


def _html_page_title_present(ctx: RuleContext) -> Outcome | None:
    if ctx.value("is_html_content") is not True or ctx.value("has_page_title") is not True:
        return None
    return Outcome(
        "Yanıt HTML içerik olarak sınıflandırıldı ve bir sayfa başlığı çıkarıldı.",
        basis=ctx.basis("content_type", "is_html_content", "has_page_title", "page_title"),
    )


def _html_page_title_missing(ctx: RuleContext) -> Outcome | None:
    if ctx.value("is_html_content") is not True or ctx.value("has_page_title") is not False:
        return None
    return Outcome(
        "Yanıt HTML içerik olarak sınıflandırıldı ancak alınan içerikten sayfa başlığı çıkarılamadı. "
        "Bu durum dinamik veya başlıksız sayfalarda görülebilir ve tek başına risk göstergesi değildir.",
        basis=ctx.basis("content_type", "is_html_content", "has_page_title", "page_title"),
    )


def _non_html_content(ctx: RuleContext) -> Outcome | None:
    if ctx.value("is_html_content") is not False:
        return None
    return Outcome(
        "Yanıt HTML olmayan bir içerik türü bildirdi; HTML sayfa başlığı değerlendirmesi uygulanmadı.",
        basis=ctx.basis("content_type", "is_html_content", "has_page_title"),
    )


def _redirects_observed(ctx: RuleContext) -> Outcome | None:
    if ctx.value("has_redirects") is not True:
        return None
    count = ctx.value("redirect_count")
    changes = []
    for index, hop in enumerate(ctx.cleaned_data["redirect_chain"]):
        destination = urlsplit(hop["to"]).hostname
        if destination and destination != urlsplit(hop["from"]).hostname:
            changes.append(index)
    note = f"{count} HTTP yönlendirme adımı gözlendi."
    if changes:
        note += f" {len(changes)} adımda farklı bir ana makine adına yönlendirme bildirildi."
    return Outcome(
        note + " Yönlendirme tek başına kötü niyet göstergesi değildir.",
        basis=ctx.basis("has_redirects", "redirect_count"),
        affected=[f"redirect_chain[{index}]" for index in changes],
        details={"host_change_indexes": changes} if changes else {},
    )


def _no_redirects_observed(ctx: RuleContext) -> Outcome | None:
    if ctx.value("status_code") is None or ctx.value("has_redirects") is not False:
        return None
    return Outcome(
        "HTTP yanıtına ulaşılırken yönlendirme adımı gözlenmedi.",
        basis=ctx.basis("status_code", "has_redirects", "redirect_count"),
    )


def _https_redirect_downgrade(ctx: RuleContext) -> Outcome | None:
    if ctx.value("has_https_downgrade") is not True:
        return None
    hops = ctx.value("https_downgrade_hops")
    return Outcome(
        "Yönlendirme zincirinde HTTPS'ten HTTP'ye geçiş gözlendi. Bu geçiş aktarım "
        "korumasını düşürür; tek başına yönlendirme sahibinin kötü niyetli olduğunu göstermez.",
        basis=ctx.basis("has_https_downgrade", "https_downgrade_hops", "redirect_count"),
        affected=[f"redirect_chain[{index}]" for index in hops],
        details={"redirect_indexes": hops},
    )


def _redirect_revisit(ctx: RuleContext) -> Outcome | None:
    visited = set()
    for index, hop in enumerate(ctx.cleaned_data["redirect_chain"]):
        visited.add(hop["from"])
        if hop["to"] in visited:
            return Outcome(
                "Yönlendirme daha önce ziyaret edilen bir adrese döndü. "
                "Bu durum oturum açma sırasında veya bir yönlendirme döngüsünde görülebilir.",
                basis=ctx.basis("redirect_count"),
                affected=[f"redirect_chain[{index}]"],
            )
    return None


RULES: tuple[Rule, ...] = (
    Rule("REDIRECT_REVISIT", "Yönlendirme aynı adrese döndü", "anomaly", "low",
         "Zincir önceki bir adrese döndü", _redirect_revisit),
    Rule("HTTP_NO_RESPONSE", "HTTP yanıtı alınamadı", "data_quality", "info",
         "Bir HTTP durum kodu yok", _no_http_response),
    Rule("HTTP_STATUS_OBSERVED", "HTTP durum kodu gözlendi", "characteristic", "info",
         "Bir HTTP durum kodu var", _http_status),
    Rule("HTTPS_USED", "HTTPS kullanıldı", "characteristic", "info",
         "Son HTTP yanıtı HTTPS üzerinden alındı", _https_used),
    Rule("HTTPS_NOT_USED", "HTTPS kullanılmadı", "characteristic", "info",
         "Son HTTP yanıtı HTTP üzerinden alındı", _https_not_used),
    Rule("HSTS_EFFECTIVE", "HSTS etkin", "characteristic", "info",
         "HTTPS yanıtında etkin pozitif max-age HSTS var", _hsts_effective),
    Rule("HSTS_NOT_EFFECTIVE", "HSTS etkin değil", "characteristic", "info",
         "HSTS koruması gözlenen yanıt için etkin değil", _hsts_not_effective),
    Rule("HSTS_UNASSESSABLE", "HSTS değerlendirilemedi", "data_quality", "info",
         "HSTS için gereken HTTPS bilgisi eksik", _hsts_unassessable),
    Rule("CSP_PRESENT", "CSP başlığı gözlendi", "characteristic", "info",
         "Content-Security-Policy başlığı mevcut", _csp_present),
    Rule("CSP_MISSING", "CSP başlığı gözlenmedi", "characteristic", "info",
         "Content-Security-Policy başlığı mevcut değil", _csp_missing),
    Rule("CONTENT_TYPE_MISSING", "İçerik türü belirtilmedi", "data_quality", "info",
         "HTTP yanıtında Content-Type yok", _content_type_missing),
    Rule("HTML_PAGE_TITLE_PRESENT", "HTML sayfa başlığı gözlendi", "characteristic", "info",
         "HTML yanıtından sayfa başlığı çıkarıldı", _html_page_title_present),
    Rule("HTML_PAGE_TITLE_MISSING", "HTML sayfa başlığı çıkarılamadı", "characteristic", "info",
         "HTML yanıtında sayfa başlığı bulunmadı", _html_page_title_missing),
    Rule("NON_HTML_CONTENT", "HTML olmayan içerik", "characteristic", "info",
         "Yanıtın içerik türü HTML değil", _non_html_content),
    Rule("REDIRECTS_OBSERVED", "Yönlendirme zinciri gözlendi", "characteristic", "info",
         "En az bir yönlendirme adımı var", _redirects_observed),
    Rule("NO_REDIRECTS_OBSERVED", "Yönlendirme gözlenmedi", "characteristic", "info",
         "HTTP yanıtına yönlendirme olmadan ulaşıldı", _no_redirects_observed),
    Rule("HTTPS_REDIRECT_DOWNGRADE", "HTTPS yönlendirmesi HTTP'ye düştü", "indicator", "low",
         "Bir yönlendirme HTTPS kaynağından HTTP hedefine geçti", _https_redirect_downgrade),
)


def severity_rank(severity: Severity) -> int:
    return ("info", "low", "medium", "high", "critical").index(severity)


class BehaviorFeatureValidationError(ValueError):
    """Feature girdisi eksik, fazla veya temiz veriyle tutarsız."""


def _utc_datetime(value: datetime | str, *, field_name: str) -> datetime:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"{field_name} geçerli ISO 8601 zaman olmalı") from exc
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError(f"{field_name} timezone bilgisi içermeli")
    return value.astimezone(timezone.utc)


def _validate_features(
    supplied: Mapping[str, Any], expected: Mapping[str, Any]
) -> dict[str, Any]:
    if not isinstance(supplied, Mapping):
        raise BehaviorFeatureValidationError("features bir mapping olmalı")

    missing = sorted(name for name in expected if name not in supplied)
    extra = sorted(str(name) for name in supplied if name not in expected)
    if missing or extra:
        raise BehaviorFeatureValidationError(
            f"Feature alanları uyuşmuyor; eksik={missing}, fazla={extra}"
        )

    inconsistent = [
        name
        for name, expected_value in expected.items()
        if type(supplied[name]) is not type(expected_value)
        or supplied[name] != expected_value
    ]
    if inconsistent:
        raise BehaviorFeatureValidationError(
            f"Feature değerleri cleaned_data ile tutarsız: {sorted(inconsistent)}"
        )
    return dict(supplied)


class BehaviorAnalyzer:
    """Temizlenmiş Behavior verisini deterministik kurallarla analiz eder."""

    def __init__(
        self,
        rules: tuple[Rule, ...] = RULES,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        codes = [rule.code for rule in rules]
        if len(codes) != len(set(codes)):
            raise ValueError("Analyzer rule code değerleri benzersiz olmalı")
        self.rules = rules
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def analyze(
        self,
        cleaned_data: dict[str, Any] | BehaviorNormalizedData,
        *,
        target: str,
        observed_at: datetime | str,
        features: Mapping[str, Any] | None = None,
    ) -> BehaviorAnalysis:
        normalized = (
            cleaned_data if isinstance(cleaned_data, BehaviorNormalizedData)
            else normalize_behavior_data(cleaned_data)
        )
        calculated_features = engineer_behavior_features(normalized)
        evaluated_features = (
            calculated_features
            if features is None
            else _validate_features(features, calculated_features)
        )
        context = RuleContext(
            cleaned_data=normalized.model_dump(by_alias=True),
            features=evaluated_features,
        )

        findings: list[BehaviorFinding] = []
        for rule in self.rules:
            outcome = rule.evaluate(context)
            if outcome is None:
                continue
            findings.append(
                BehaviorFinding(
                    code=rule.code,
                    title=rule.title,
                    category=rule.category,
                    severity=rule.severity,
                    rationale=outcome.rationale,
                    entity=target,
                    affected=outcome.affected,
                    basis=outcome.basis,
                    details=outcome.details,
                    is_anomaly=rule.category == "anomaly",
                )
            )

        findings.sort(key=lambda finding: (-severity_rank(finding.severity), finding.code))
        return BehaviorAnalysis(
            target=target,
            observed_at=_utc_datetime(observed_at, field_name="observed_at"),
            analyzed_at=_utc_datetime(self.clock(), field_name="analyzed_at"),
            rules_version=RULES_VERSION,
            rules_evaluated=[rule.code for rule in self.rules],
            findings=findings,
        )


def analyze_behavior(
    cleaned_data: dict[str, Any],
    *,
    target: str,
    observed_at: datetime | str,
    features: Mapping[str, Any] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> BehaviorAnalysis:
    """Behavior analiz motoru için fonksiyon arayüzü."""

    return BehaviorAnalyzer(clock=clock).analyze(
        cleaned_data,
        target=target,
        observed_at=observed_at,
        features=features,
    )


def analyze_behavior_collection(
    envelope: CollectionEnvelope | Mapping[str, Any],
    *,
    features: Mapping[str, Any] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> BehaviorAnalysis:
    """Ortak collection kaydını değiştirmeden ayrı BehaviorAnalysis üretir."""

    collection = (
        envelope
        if isinstance(envelope, CollectionEnvelope)
        else CollectionEnvelope.model_validate(envelope)
    )
    if collection.module != "behavior":
        raise ValueError("Behavior analizine yalnız behavior envelope verilebilir")

    return BehaviorAnalyzer(clock=clock).analyze(
        collection.raw_data,
        target=collection.target,
        observed_at=collection.collected_at,
        features=features,
    )


def carry_behavior_analysis(
    analysis: BehaviorAnalysis,
    *,
    envelope: CollectionEnvelope,
) -> BehaviorAnalysisRecord:
    """Kimlikleri doğrudan ilgili Behavior CollectionEnvelope üzerinden taşır."""

    if not isinstance(analysis, BehaviorAnalysis):
        raise TypeError("analysis bir BehaviorAnalysis olmalı")
    if not isinstance(envelope, CollectionEnvelope):
        raise TypeError("envelope gerçek bir CollectionEnvelope olmalı")
    if envelope.module != "behavior":
        raise ValueError("Behavior analizine yalnız behavior envelope bağlanabilir")
    if analysis.target != envelope.target:
        raise ValueError("analysis.target envelope.target ile eşleşmeli")

    envelope_observed_at = _utc_datetime(
        envelope.collected_at,
        field_name="envelope.collected_at",
    )
    if analysis.observed_at != envelope_observed_at:
        raise ValueError("analysis.observed_at envelope.collected_at ile eşleşmeli")

    return BehaviorAnalysisRecord(
        collection_id=envelope.collection_id,
        assessment_id=envelope.assessment_id,
        analysis=analysis,
    )


__all__ = [
    "BehaviorAnalysis",
    "BehaviorAnalysisRecord",
    "BehaviorAnalyzer",
    "BehaviorFeatureValidationError",
    "BehaviorFinding",
    "Outcome",
    "RULES",
    "RULES_VERSION",
    "Rule",
    "RuleContext",
    "analyze_behavior",
    "analyze_behavior_collection",
    "carry_behavior_analysis",
]
