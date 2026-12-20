"""Safe mode: after repeated validation failures or an invariant error, the engine falls back to Monitor-only."""
from __future__ import annotations

from collections.abc import Collection

from pydantic import BaseModel, ConfigDict, Field

from core.schemas import ActionType


class SafeModeConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    max_consecutive_failures: int = Field(ge=1)


class SafeMode:
    def __init__(self, cfg: SafeModeConfig):
        self._cfg = cfg
        self._failures = 0
        self.active = False
        self.reason: str | None = None  # shown in the dashboard banner

    def record_failure(self, reason: str) -> None:
        self._failures += 1
        if self._failures >= self._cfg.max_consecutive_failures:
            self.trip(reason)

    def record_ok(self) -> None:
        self._failures = 0

    def trip(self, reason: str) -> None:
        self.active = True
        self.reason = reason

    def reset(self) -> None:
        """Operator action only."""
        self.active, self.reason, self._failures = False, None, 0

    def filter_allowed(self, allowed: Collection[ActionType]) -> set[ActionType]:
        return {ActionType.MONITOR} & set(allowed) if self.active else set(allowed)