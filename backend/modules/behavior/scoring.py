"""Versioned HTTP risk contract shared by analysis and snapshot validation."""

from typing import Annotated

from pydantic import Field

from common.envelope import CollectionStatus

SCORE_MODEL_VERSION = "1.0"
RiskScore = Annotated[int, Field(strict=True, ge=0, le=100)]
RiskPoints = Annotated[int, Field(strict=True, ge=1, le=100)]


def score_v1(
    collection_status: CollectionStatus, codes: set[str], is_html_content: bool | None
) -> tuple[int | None, dict[str, int]]:
    """Keep this version stable so previously saved snapshots remain verifiable."""
    contributions = {}
    assessable = (
        collection_status == "success"
        and "HTTP_STATUS_OBSERVED" in codes
        and bool(codes & {"HTTPS_USED", "HTTPS_NOT_USED"})
    )
    if assessable:
        # Count transport exposure once, even when a downgrade ends on HTTP.
        if "HTTPS_REDIRECT_DOWNGRADE" in codes:
            contributions["HTTPS_REDIRECT_DOWNGRADE"] = 50
        elif "HTTPS_NOT_USED" in codes:
            contributions["HTTPS_NOT_USED"] = 40
        if "HTTPS_USED" in codes and "HSTS_NOT_EFFECTIVE" in codes:
            contributions["HSTS_NOT_EFFECTIVE"] = 10
        if is_html_content and "CSP_MISSING" in codes:
            contributions["CSP_MISSING"] = 5
    return (sum(contributions.values()) if assessable else None), contributions
