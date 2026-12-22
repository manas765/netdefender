"""Detector interface. Every detector implements these three methods."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from core.schemas import Anomaly, WindowFeatures


class Detector(ABC):
    name: str

    @abstractmethod
    def update(self, window: WindowFeatures) -> Anomaly | None:
        """Look at one window. Return an Anomaly if it is flagged, else None."""

    @abstractmethod
    def reset(self) -> None:
        """Forget everything learned so far."""

    @abstractmethod
    def get_state(self) -> dict[str, Any]:
        """Return the internal state, for tests and debugging."""