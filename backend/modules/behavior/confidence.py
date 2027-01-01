"""Measurement coverage v1. Risk codes and response values do not determine confidence."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from common.envelope import CollectionStatus
from modules.behavior.normalization import BehaviorNormalizedData

ConfidenceScore = Annotated[int, Field(strict=True, ge=0, le=100)]


class Coverage(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    complete: bool
    response: bool
    timing: bool
    protocol: bool
    redirects: bool
    content_type: bool
    hsts: bool
    csp: bool

    @property
    def score(self) -> int | None:
        if not (self.response or self.redirects):
            return None
        checks = self.model_dump()
        return (100 * sum(checks.values()) + len(checks) // 2) // len(checks)


def coverage_v1(
    status: CollectionStatus, observation: BehaviorNormalizedData, raw: dict, issues: list[str],
) -> Coverage:
    response = observation.status_code is not None and status != "failed"
    protocol = response and observation.https_enabled is not None
    headers = raw.get("security_headers", {})
    # A key with a null value means the collector inspected the response and
    # found no such header. An omitted key gives us no measurement.
    return Coverage(
        complete=response and status == "success",
        response=response,
        timing=response and observation.response_time_seconds is not None,
        protocol=protocol,
        redirects=(status != "failed" and (response or bool(observation.redirect_chain))
                   and "redirect_chain" in raw and "redirect_target_invalid" not in issues),
        content_type=response and "content_type" in raw and "content_type_invalid" not in issues,
        hsts=protocol and "hsts" in headers,
        csp=response and "csp" in headers,
    )
