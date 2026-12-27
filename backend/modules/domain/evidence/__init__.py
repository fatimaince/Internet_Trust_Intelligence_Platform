
"""Domain Evidence Generation package."""

from modules.domain.evidence.models import (
    EvidenceDraft,
    EvidenceValidationError,
)

from modules.domain.evidence.builder import (
    EvidenceBuildError,
    build_evidence,
)

from modules.domain.evidence.sources import (
    SOURCE_DEFINITIONS,
    SUPPORTED_SOURCE_CODES,
    get_finding_sources,
    get_feature_source,
    get_source,
    validate_source_configuration,
)

__all__ = [
    "EvidenceDraft",
    "EvidenceValidationError",
    "EvidenceBuildError",
    "build_evidence",
    "SOURCE_DEFINITIONS",
    "SUPPORTED_SOURCE_CODES",
    "get_finding_sources",
    "get_feature_source",
    "get_source",
    "validate_source_configuration",
]
