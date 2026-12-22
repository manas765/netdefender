"""Detector A: fixed connections-per-minute threshold. Baseline only."""
from __future__ import annotations

from typing import Any

from core.config import ConfidenceCfg, FixedRate
from core.schemas import Anomaly, WindowFeatures
from detection.base import Detector
from detection.confidence import confidence

SECONDS_PER_MINUTE = 60.0


class FixedRateDetector(Detector):
    name = "fixed_rate"

    def __init__(self, cfg: FixedRate, conf_cfg: ConfidenceCfg) -> None:
        self._cfg = cfg
        self._conf = conf_cfg
        self._streak: dict[str, int] = {}

    def update(self, window: WindowFeatures) -> Anomaly | None:
        span = window.window_end - window.window_start
        rate = window.conn_count * SECONDS_PER_MINUTE / span
        limit = self._cfg.max_conns_per_min

        if rate <= limit:
            self._streak.pop(window.src, None)
            return None

        n = self._streak.get(window.src, 0) + 1
        self._streak[window.src] = n
        magnitude = min(1.0, rate / (limit * self._cfg.full_magnitude_multiple))
        return Anomaly(
            id=f"{self.name}:{window.src}:{window.window_end:g}",
            device_id=window.src,
            rule=self.name,
            magnitude=magnitude,
            confidence=confidence(n, False, self._conf),
            observed=rate,
            baseline=limit,
            window_start=window.window_start,
            window_end=window.window_end,
            reasons=[f"{rate:.0f} connections/min is above the fixed limit of {limit:.0f}"],
        )

    def reset(self) -> None:
        self._streak.clear()

    def get_state(self) -> dict[str, Any]:
        return {"streak": dict(self._streak)}