"""Optional Reputation history. A storage problem never fails an analysis."""
from __future__ import annotations

import logging
from collections.abc import Callable
from typing import TYPE_CHECKING

from modules.reputation.anomaly.snapshot import ReputationSnapshot

if TYPE_CHECKING:
    from app.database.repositories import ReputationRepository
    from app.schemas.reputation import ReputationAnalyzeResponse

log = logging.getLogger(__name__)


class ReputationHistory:
    """Read the baselines of one analysis, then store that analysis as a baseline."""

    def __init__(self, repository: Callable[[], ReputationRepository]):
        self._repository = repository
        self._current: ReputationSnapshot | None = None

    def load(self, current: ReputationSnapshot) -> list[ReputationSnapshot] | None:
        self._current = current
        try:
            return self._repository().load_baselines(current)
        except Exception:
            # Database errors can contain private details; never log them.
            log.error("Reputation history could not be read")
            return None

    def save(self, target: str, response: ReputationAnalyzeResponse) -> None:
        self._repository().save(target, response, snapshot=self._current)
