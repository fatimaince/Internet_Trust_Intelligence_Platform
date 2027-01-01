"""Synchronous, non-persistent Reputation analysis."""
from __future__ import annotations

import re
from ipaddress import ip_address
from urllib.parse import unquote, urlsplit
from uuid import UUID, uuid4

from app.schemas.reputation import ReputationAnalyzeResponse, collection_error
from modules.reputation.analyzers.engine import analyze_reputation
from modules.reputation.analyzers.config import RULES_VERSION
from modules.reputation.collector import build_providers, collect_with_evidence
from modules.reputation.integration import to_reputation_module_result
from modules.reputation.providers import BaseProvider
from modules.reputation.scoring.context import build_scoring_context
from modules.reputation.scoring.engine import score_reputation
from modules.reputation.targets import InvalidTarget, Target, parse_target

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_SENSITIVE = re.compile(
    r"token|secret|password|passwd|session|signature|apikey|accesskey|"
    r"privatekey|credential|authorization|cookie|bearer|csrf|jwt|"
    r"^(?:key|pwd|pass|auth|sig|sid|code|oauth|authkey|authcode|clientkey|xamzcredential)$"
)


def _check_query(query: str) -> None:
    # Inspect decoded names without rebuilding or lowercasing the submitted URL.
    for _ in range(4):
        for pair in re.split(r"[&;]", query):
            key = pair.partition("=")[0].casefold()
            if _SENSITIVE.search(re.sub(r"[^a-z0-9]", "", key)):
                raise InvalidTarget("Sensitive query parameter")
        decoded = unquote(query, errors="strict")
        if decoded == query:
            return
        query = decoded
    raise InvalidTarget("Invalid query encoding")


def _validate_host(host: str) -> None:
    try:
        address = ip_address(host)
    except ValueError:
        labels = host.split(".")
        if (len(labels) < 2 or len(host) > 253
                or any(not _LABEL.fullmatch(label) for label in labels)
                or re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", labels[-1])):
            raise InvalidTarget("Invalid domain")
    else:
        if not address.is_global or address.is_multicast or address.is_reserved:
            raise InvalidTarget("Expected a public address")


def _validated_target(value: str) -> Target:
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        raise InvalidTarget("Invalid target")
    raw = value.strip()
    if not raw or re.search(r"[\x00-\x1f\x7f]", value) or re.search(r"[\s\\]", raw):
        raise InvalidTarget("Invalid target")
    if "://" in raw:
        raw = raw.partition("#")[0]
        parts = urlsplit(raw)
        if (parts.scheme not in {"https", "http"} or not parts.hostname
                or "@" in parts.netloc or "%" in parts.netloc
                or parts.netloc.endswith(":") or parts.port == 0
                or parts.hostname.endswith("..")
                or re.search(r"%(?![0-9a-fA-F]{2})", raw)):
            raise InvalidTarget("Invalid URL")
        if "[" in parts.netloc and not re.fullmatch(r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?", parts.netloc):
            raise InvalidTarget("Invalid IPv6 authority")
        _check_query(parts.query)
    elif any(c in raw for c in "/@?#%[]") or raw.endswith(".."):
        raise InvalidTarget("Invalid host")
    parsed = parse_target(raw)
    _validate_host(parsed.host)
    return parsed


def run_reputation_analysis(
    target: str,
    *,
    assessment_id: UUID | None = None,
    providers: list[BaseProvider] | None = None,
) -> ReputationAnalyzeResponse:
    """Reuse one collector record, its evidence, and one set of scores."""
    try:
        parsed = _validated_target(target)
    except ValueError:
        raise InvalidTarget("Invalid or sensitive reputation target") from None

    if assessment_id is not None and not isinstance(assessment_id, UUID):
        raise ValueError("Invalid assessment identity")
    assessment = assessment_id if assessment_id is not None else uuid4()
    candidates = build_providers() if providers is None else providers
    seen: set[str] = set()
    applicable: list[BaseProvider] = []
    expected: list[str] = []
    for provider in candidates:
        name = provider.name.strip().lower()
        if not name or name in seen:
            raise ValueError("Missing or duplicate provider name")
        seen.add(name)
        if provider.supports(parsed):
            applicable.append(provider)
            expected.append(name)

    record, evidence = collect_with_evidence(parsed.original, str(assessment), applicable)
    if record.get("assessment_id") != str(assessment) or record.get("target") != parsed.original:
        raise ValueError("Collection identity mismatch")
    if record.get("collection_id") != str(evidence.collection_id):
        raise ValueError("Evidence collection identity mismatch")

    context = build_scoring_context(
        record, evidence_context=evidence, expected_providers=tuple(expected) or None,
    )
    analysis = analyze_reputation(record, history=None, evidence_context=context.evidence_context)
    scores = score_reputation(analysis, context)
    result = to_reputation_module_result(analysis, context, scores, history=None)
    return ReputationAnalyzeResponse(
        analysis_id=uuid4(),
        assessment_id=assessment,
        collection_id=context.collection_id,
        collection_status=context.collection_status,
        collected_at=context.observed_at,
        rules_version=analysis.rules_version or RULES_VERSION,
        score_model_version=scores.scoring_version,
        sources=tuple(record.get("sources", ())),
        error_code=collection_error(context.collection_status),
        module_result=result,
    )
