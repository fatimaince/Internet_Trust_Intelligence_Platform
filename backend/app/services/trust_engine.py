"""Versioned, conservative aggregation for the four normalized module risk scores."""

from math import fsum

from app.schemas.assessment import AssessmentModuleRun, TrustSummary

TRUST_POLICY_VERSION = "equal-weight-v1.0"
MINIMUM_SCORABLE_MODULES = 2
ELIGIBLE_STATUSES = frozenset({"completed", "partial"})
ELIGIBLE_QUALITY = frozenset({"sufficient", "partial"})


def calculate_trust_summary(runs: tuple[AssessmentModuleRun, ...] | list[AssessmentModuleRun]) -> TrustSummary:
    """Combine usable module risks without treating missing results as zero.

    Risk is the equal-weight arithmetic mean of modules that produced a valid
    0–100 score with sufficient or partial data. At least two modules are
    required before an overall trust score is claimed.

    Confidence is coverage-adjusted: sum of each module's confidence (unknown
    or unavailable is zero) divided by the number of expected module runs.
    This makes missing modules reduce confidence without changing the risk
    average. The policy is transparent and intentionally uncalibrated.
    """
    modules = tuple(runs)
    if not modules:
        return TrustSummary(status="not_assessable")

    eligible = [
        run for run in modules
        if run.execution_status in ELIGIBLE_STATUSES
        and run.collection_status in {"success", "partial"}
        and run.data_quality in ELIGIBLE_QUALITY
        and run.risk_score is not None
    ]
    if len(eligible) < MINIMUM_SCORABLE_MODULES:
        return TrustSummary(status="not_assessable")

    risk_score = round(fsum(float(run.risk_score) for run in eligible) / len(eligible), 2)
    trust_score = round(100.0 - risk_score, 2)
    confidence_score = round(
        fsum(float(run.confidence_score or 0.0) for run in modules) / len(modules),
        2,
    )
    return TrustSummary(
        status="calculated",
        risk_score=risk_score,
        trust_score=trust_score,
        confidence_score=confidence_score,
        score_model_version=TRUST_POLICY_VERSION,
    )
