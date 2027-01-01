
"""Unified risk and trust scoring policy, version 1.0.0."""

from collections.abc import Sequence

from app.schemas.assessment import AssessmentModuleRun, TrustSummary


MODEL_VERSION = "1.0.0"

MODULE_WEIGHTS = {
    "domain": 0.25,
    "infrastructure": 0.25,
    "behavior": 0.25,
    "reputation": 0.25,
}


def calculate_trust(
    modules: Sequence[AssessmentModuleRun],
) -> TrustSummary:
    """Calculate aggregate scores from four sufficient module results."""

    runs = {run.module: run for run in modules}

    if (
        len(modules) != len(MODULE_WEIGHTS)
        or set(runs) != set(MODULE_WEIGHTS)
        or len({run.assessment_id for run in modules}) != 1
    ):
        return TrustSummary(status="not_assessable")

    for run in runs.values():
        if (
            run.execution_status != "completed"
            or run.collection_status != "success"
            or run.data_quality != "sufficient"
            or run.risk_score is None
        ):
            return TrustSummary(status="not_assessable")

    risk_score = round(
        sum(
            runs[name].risk_score * weight
            for name, weight in MODULE_WEIGHTS.items()
        ),
        2,
    )

    trust_score = round(100.0 - risk_score, 2)

    confidence_score = None

    if all(run.confidence_score is not None for run in runs.values()):
        confidence_score = round(
            sum(
                runs[name].confidence_score * weight
                for name, weight in MODULE_WEIGHTS.items()
            ),
            2,
        )

    return TrustSummary(
        status="calculated",
        risk_score=risk_score,
        trust_score=trust_score,
        confidence_score=confidence_score,
        score_model_version=MODEL_VERSION,
    )
