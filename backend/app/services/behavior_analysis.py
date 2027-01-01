"""Application service for the synchronous Behavior analysis pipeline.

The service uses the same common CollectionEnvelope as every other module. It
accepts a caller-owned assessment_id so a future shared orchestrator can run
Domain, Infrastructure, Behavior and Reputation under one assessment.
The API layer persists validated results separately from the analysis.
"""

from __future__ import annotations

from uuid import UUID

from app.schemas.behavior import BehaviorAnalyzeResponse
from common.envelope import CollectionEnvelope, new_uuid
from modules.behavior.analysis import RULES, BehaviorAnalyzer, carry_behavior_analysis
from modules.behavior.collector import BODY_LIMIT, TIME_LIMIT, TLS_ERROR, collect
from modules.behavior.confidence import coverage_v1
from modules.behavior.feature_engineering import engineer_behavior_features
from modules.behavior.normalization import normalize_behavior_data
from modules.behavior.scoring import SCORE_MODEL_VERSION, score_v1


def run_behavior_analysis(
    target: str,
    *,
    assessment_id: UUID | str | None = None,
) -> BehaviorAnalyzeResponse:
    """Collect → normalize → feature engineering → analysis → envelope binding."""

    resolved_assessment_id = str(UUID(str(assessment_id))) if assessment_id is not None else new_uuid()
    raw_record = collect(target, assessment_id=resolved_assessment_id)
    envelope = CollectionEnvelope.model_validate(raw_record)

    if envelope.module != "behavior":
        raise ValueError("Collector behavior dışı bir envelope döndürdü")
    if envelope.assessment_id != resolved_assessment_id:
        raise ValueError("Collector assessment_id değerini değiştirdi")

    # Keep structural validation strict while isolating bad server-supplied fields.
    issues: list[str] = []
    normalized = normalize_behavior_data(envelope.raw_data, issues=issues)
    status = envelope.collection_status
    # Normalization fills absent keys with null. Do not turn missing measurements
    # into security findings or award risk points for unobserved headers.
    excluded = set()
    if normalized.status_code is not None:
        headers = envelope.raw_data.get("security_headers", {})
        if "csp" not in headers:
            excluded.update(("CSP_MISSING", "CSP_PRESENT"))
        if "hsts" not in headers:
            excluded.update(("HSTS_EFFECTIVE", "HSTS_NOT_EFFECTIVE"))
        if "content_type" not in envelope.raw_data or "content_type_invalid" in issues:
            excluded.add("CONTENT_TYPE_MISSING")
        if "redirect_chain" not in envelope.raw_data:
            excluded.add("NO_REDIRECTS_OBSERVED")
        if excluded and not issues:
            issues.append("measurement_unavailable")
    if envelope.error == BODY_LIMIT or envelope.error == TIME_LIMIT:
        # A missing title in a prefix is not evidence that the page has none.
        excluded.add("HTML_PAGE_TITLE_MISSING")
    if issues and status == "success":
        status = "partial"
    # The raw envelope error may contain exception text or request credentials.
    error = None if status == "success" else f"collection_{status}"
    if envelope.error in (TLS_ERROR, TIME_LIMIT, BODY_LIMIT) and status != "success":
        error = "body_limit" if envelope.error == BODY_LIMIT else envelope.error
    elif issues:
        error = ", ".join(issues)
    features = engineer_behavior_features(normalized)
    coverage = coverage_v1(status, normalized, envelope.raw_data, issues)
    rules = tuple(rule for rule in RULES if rule.code not in excluded)
    analysis = BehaviorAnalyzer(rules=rules).analyze(
        normalized, target=envelope.target, observed_at=envelope.collected_at, features=features
    )
    if "HTML_PAGE_TITLE_MISSING" in excluded and features["has_page_title"] is False:
        features["has_page_title"] = None
    if not coverage.csp or not coverage.hsts:
        for header in ("csp", "hsts"):
            if not getattr(coverage, header):
                features["has_" + header] = None
        features["security_header_count"] = None
    carried = carry_behavior_analysis(analysis, envelope=envelope)

    risk_score, contributions = score_v1(
        status, {item.code for item in analysis.findings}, features["is_html_content"]
    )
    return BehaviorAnalyzeResponse(
        confidence_score=coverage.score,
        confidence_checks=coverage,
        risk_score=risk_score,
        score_model_version=SCORE_MODEL_VERSION,
        risk_contributions=contributions,
        module="behavior",
        collection_id=carried.collection_id,
        assessment_id=carried.assessment_id,
        target=envelope.target,
        collection_status=status,
        collected_at=envelope.collected_at,
        collection_error=error,
        normalized_data=normalized.model_dump(mode="json", by_alias=True),
        features=features,
        analysis=analysis,
    )


__all__ = ["run_behavior_analysis"]
