
"""Unified risk and trust scoring policy, version 1.2.0."""

from collections.abc import Sequence

from app.schemas.assessment import AssessmentModuleRun, TrustSummary


MODEL_VERSION = "1.2.0"
# Kayıtta ve arayüzde geçici skoru tam skordan ayırır; yeni sütun gerektirmez.
PROVISIONAL_VERSION = f"{MODEL_VERSION}-provisional"
MIN_USABLE_MODULES = 3
# Bu değerden itibaren Reputation riski ortalamada eritilmez. Yalnızca Reputation
# doğrudan tehdit kaydına bakar; örneğin süresi dolmuş sertifika (Domain) tehdit değildir.
REPUTATION_FLOOR = 60.0

MODULE_WEIGHTS = {
    "domain": 0.25,
    "infrastructure": 0.25,
    "behavior": 0.25,
    "reputation": 0.25,
}


def _has_risk(run: AssessmentModuleRun) -> bool:
    return (
        run.execution_status in ("completed", "partial")
        and run.collection_status in ("success", "partial")
        and run.risk_score is not None
    )


def _is_complete(run: AssessmentModuleRun) -> bool:
    return (
        _has_risk(run)
        and run.execution_status == "completed"
        and run.collection_status == "success"
        and run.data_quality == "sufficient"
    )


def calculate_trust(
    modules: Sequence[AssessmentModuleRun],
) -> TrustSummary:
    """Score four complete modules, or give a provisional score from at least three.

    A module without a risk is left out, never counted as zero risk. It counts
    as zero confidence instead. A serious reputation risk is a lower bound for
    the aggregate risk, so three clean modules cannot average a known threat away.
    """

    runs = {run.module: run for run in modules}

    if (
        len(modules) != len(MODULE_WEIGHTS)
        or set(runs) != set(MODULE_WEIGHTS)
        or len({run.assessment_id for run in modules}) != 1
    ):
        return TrustSummary(status="not_assessable")

    usable = {name: run for name, run in runs.items() if _has_risk(run)}

    if len(usable) < MIN_USABLE_MODULES:
        return TrustSummary(status="not_assessable")

    total_weight = sum(MODULE_WEIGHTS[name] for name in usable)
    risk_score = round(
        sum(run.risk_score * MODULE_WEIGHTS[name] for name, run in usable.items())
        / total_weight,
        2,
    )

    reputation = usable.get("reputation")
    if reputation is not None and reputation.risk_score >= REPUTATION_FLOOR:
        risk_score = max(risk_score, reputation.risk_score)

    confidence_score = None

    if all(run.confidence_score is not None for run in usable.values()):
        confidence_score = round(
            sum(
                run.confidence_score * MODULE_WEIGHTS[name]
                for name, run in usable.items()
            ),
            2,
        )

    complete = all(_is_complete(run) for run in runs.values())

    return TrustSummary(
        status="calculated",
        risk_score=risk_score,
        trust_score=round(100.0 - risk_score, 2),
        confidence_score=confidence_score,
        score_model_version=MODEL_VERSION if complete else PROVISIONAL_VERSION,
    )
