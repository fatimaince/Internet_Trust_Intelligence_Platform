"""Run each existing analysis pipeline once and expose only public run metadata."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from uuid import UUID, uuid4

from app.api.deps import get_collector, get_domain_collector
from app.core.config import Settings
from app.database.client import DatabaseNotConfiguredError, get_supabase
from app.database.repositories import AnalysisRepository, EvidenceRepository, FindingRepository, ReputationRepository
from app.schemas.assessment import AssessmentDetail, AssessmentModuleRun
from app.services.behavior_assessment import execute_behavior_assessment
from app.services.domain import domain_analysis, domain_read
from app.services.infrastructure_analysis import CapacityExceeded
from app.services.infrastructure_execution import execute_infrastructure
from app.services.reputation_analysis import run_reputation_analysis
from app.services.reputation_history import ReputationHistory
from app.services.trust_engine import calculate_trust
from modules.reputation.targets import InvalidTarget


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ActiveAnalysis(Exception):
    """A local job from another assessment cannot supply this run's identity."""


def _domain(host, parent, run_id, start, settings):
    client = get_supabase()
    request = domain_analysis.request_analysis(
        client, host, max_active=settings.max_concurrent_analyses,
        reuse_minutes=settings.inflight_reuse_minutes,
    )
    if request.reused:
        raise ActiveAnalysis
    local_id = request.analysis_id
    collection = domain_analysis.run_analysis(
        client, get_domain_collector(), local_id, assessment_id=parent,
    )
    row = AnalysisRepository(client).get_for_module(local_id, "domain")
    if not row or row["domain"] != host or row["status"] not in ("completed", "failed"):
        raise RuntimeError("Missing final Domain record")

    status = collection.status if collection else None
    success = row["status"] == "completed" and status in ("success", "partial")
    # Only reference persisted rows. No second collection, scoring or insert.
    result = domain_read.get_module_result(row, []) if success else {}
    findings = FindingRepository(client).list_for_analysis(local_id)
    evidence = EvidenceRepository(client).list_for_analysis(local_id)
    error = None
    if not success:
        error = "collection_failed" if status == "failed" else "analysis_failed"
    elif status == "partial":
        error = "collection_partial"
    return AssessmentModuleRun(
        assessment_id=parent, module_run_id=run_id, module="domain",
        analysis_id=UUID(local_id), collection_ids=(collection.collection_id,) if collection else (),
        started_at=start, completed_at=_now(), collection_status=status,
        execution_status=("partial" if status == "partial" else "completed") if success else "failed",
        persistence_status="saved",
        data_quality=("partial" if status == "partial" else "sufficient") if success else "insufficient",
        risk_score=result.get("risk_score"), confidence_score=result.get("confidence_score"),
        score_model_version=row.get("score_model_version") if success else None,
        finding_ids=tuple(UUID(str(f["id"])) for f in findings if f.get("id")),
        evidence_ids=tuple(UUID(str(e["id"])) for e in evidence if e.get("id")),
        error_code=error,
    )


def _reputation(target, parent, run_id, start, settings):
    history = ReputationHistory(lambda: ReputationRepository(
        get_supabase(), history_key=settings.reputation_history_key,
    ))
    response = run_reputation_analysis(target, assessment_id=parent, history=history)
    result = response.module_result
    if response.assessment_id != parent or result.module != "reputation":
        raise ValueError("Foreign Reputation result")

    persistence_status = "failed"
    try:
        history.save(target, response)
        persistence_status = "saved"
    except Exception:
        # Keep a valid module score when the optional history write fails.
        persistence_status = "failed"

    status = response.collection_status
    return AssessmentModuleRun(
        assessment_id=parent, module_run_id=run_id, module="reputation",
        analysis_id=response.analysis_id,
        collection_ids=(response.collection_id,), started_at=start, completed_at=_now(),
        execution_status="completed" if status == "success" else status,
        collection_status=status, persistence_status=persistence_status,
        data_quality={"success": "sufficient", "partial": "partial", "failed": "insufficient"}[status],
        risk_score=result.risk_score, confidence_score=result.confidence_score,
        score_model_version=response.score_model_version, error_code=response.error_code,
    )


def _run(module, host, target, parent, run_id, settings):
    start = _now()
    try:
        if module == "domain":
            run = _domain(host, parent, run_id, start, settings)
        elif module == "infrastructure":
            run = execute_infrastructure(
                get_supabase(), get_collector(), host, assessment_id=parent, module_run_id=run_id,
                max_concurrent=settings.max_concurrent_analyses,
                reuse_minutes=settings.inflight_reuse_minutes,
                stale_minutes=settings.analysis_stale_minutes,
            )
            if run.execution_status in ("pending", "running"):
                raise ActiveAnalysis
        elif module == "behavior":
            run = execute_behavior_assessment(target, assessment_id=parent, module_run_id=run_id)
        else:
            run = _reputation(target, parent, run_id, start, settings)
        if (run.module, run.assessment_id, run.module_run_id) != (module, parent, run_id):
            raise ValueError("Foreign module result")
        return run
    except (ActiveAnalysis, CapacityExceeded, domain_analysis.CapacityExceeded, DatabaseNotConfiguredError):
        status, error = "skipped", "unavailable"
    except InvalidTarget:
        status, error = "failed", "invalid_target"
    except TimeoutError:
        status, error = "timed_out", "timeout"
    except Exception:
        # Exceptions can include the private target, credentials or provider data.
        status, error = "failed", "analysis_failed"
    return AssessmentModuleRun(
        assessment_id=parent, module_run_id=run_id, module=module, started_at=start,
        completed_at=_now(), execution_status=status, data_quality="insufficient", error_code=error,
    )


def execute_assessment(host: str, target: str, settings: Settings) -> AssessmentDetail:
    """The API bounds concurrent assessments. Workers inherit module-specific timeouts."""
    parent = uuid4()
    start = _now()
    modules = ("domain", "infrastructure", "behavior", "reputation")
    with ThreadPoolExecutor(max_workers=len(modules), thread_name_prefix="assessment") as pool:
        futures = [pool.submit(_run, name, host, target, parent, uuid4(), settings) for name in modules]
        runs = [future.result() for future in futures]

    # Reject a broken adapter's colliding references without dropping healthy siblings.
    seen = {parent, *(run.module_run_id for run in runs)}
    for index, run in enumerate(runs):
        refs = run.execution_ids[1:]
        if seen.intersection(refs):
            runs[index] = AssessmentModuleRun(
                assessment_id=parent, module=run.module, module_run_id=run.module_run_id,
                started_at=start, completed_at=_now(), execution_status="failed",
                data_quality="insufficient", error_code="analysis_failed",
            )
        else:
            seen.update(refs)

    states = {run.execution_status for run in runs}
    status = "failed"
    if states == {"completed"}:
        status = "completed"
    elif states & {"partial", "completed"}:
        status = "partial"
    return AssessmentDetail(
        assessment_id=parent, display_target=host, target_type="url" if "://" in target else "domain",
        started_at=start, completed_at=_now(), status=status, modules=tuple(runs),
        trust=calculate_trust(runs),
    )
