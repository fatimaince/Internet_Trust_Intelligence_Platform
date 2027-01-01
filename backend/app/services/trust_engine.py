"""Transparent v1 aggregation of the four module risk/confidence outputs.

This is an equal-weight baseline, not a statistically calibrated prediction model.
Missing or unassessable module outputs are excluded from risk aggregation rather
than being interpreted as zero risk. Confidence is penalized by the fraction of
configured module weight that supplies an explicit confidence value.
"""

from __future__ import annotations

from math import fsum
from typing import Iterable

from app.schemas.assessment import AssessmentModuleRun, TrustSummary

TRUST_SCORE_MODEL_VERSION = "1.0.0"

# Equal weights intentionally avoid implying that one module is better calibrated
# than another before a representative labelled validation set is available.
MODULE_WEIGHTS: dict[str, float] = {
    "domain": 0.25,
    "infrastructure": 0.25,
    "behavior": 0.25,
    "reputation": 0.25,
}

_TOTAL_WEIGHT = fsum(MODULE_WEIGHTS.values())


def _assessable(run: AssessmentModuleRun) -> bool:
    """A score is usable only when the module reports a completed/partial result."""
    return (
        run.module in MODULE_WEIGHTS
        and run.execution_status in ("completed", "partial")
        and run.collection_status != "failed"
        and run.data_quality in ("sufficient", "partial")
        and run.risk_score is not None
    )


def calculate_trust_summary(runs: Iterable[AssessmentModuleRun]) -> TrustSummary:
    """Calculate the overall risk, inverse trust score and conservative confidence."""
    selected: dict[str, AssessmentModuleRun] = {}
    for run in runs:
        if run.module in selected:
            raise ValueError(f"Duplicate trust input for module: {run.module}")
        selected[run.module] = run

    usable = {
        name: run
        for name, run in selected.items()
        if _assessable(run)
    }
    if not usable:
        return TrustSummary(status="not_assessable")

    risk_weight = fsum(MODULE_WEIGHTS[name] for name in usable)
    if risk_weight <= 0:
        return TrustSummary(status="not_assessable")

    risk = fsum(
        float(run.risk_score) * MODULE_WEIGHTS[name]
        for name, run in usable.items()
    ) / risk_weight

    confidence_inputs = {
        name: run
        for name, run in usable.items()
        if run.confidence_score is not None
    }
    confidence_weight = fsum(
        MODULE_WEIGHTS[name] for name in confidence_inputs
    )
    confidence = None
    if confidence_weight > 0:
        reported_confidence = fsum(
            float(run.confidence_score) * MODULE_WEIGHTS[name]
            for name, run in confidence_inputs.items()
        ) / confidence_weight
        # Missing modules and modules without an explicit confidence score reduce
        # aggregate confidence. They never manufacture a low/high confidence value.
        confidence = round(
            reported_confidence * confidence_weight / _TOTAL_WEIGHT, 2
        )

    risk = round(min(100.0, max(0.0, risk)), 2)
    trust = round(100.0 - risk, 2)
    return TrustSummary(
        status="calculated",
        risk_score=risk,
        trust_score=trust,
        confidence_score=confidence,
        score_model_version=TRUST_SCORE_MODEL_VERSION,
    )


__all__ = [
    "MODULE_WEIGHTS",
    "TRUST_SCORE_MODEL_VERSION",
    "calculate_trust_summary",
]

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
