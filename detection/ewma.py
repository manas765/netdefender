"""Detector A': per-source EWMA of connection rate, z-score, flagged 2 windows in a row."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from core.config import ConfidenceCfg, Ewma
from core.schemas import Anomaly, WindowFeatures
from detection.base import Detector
from detection.confidence import confidence

SECONDS_PER_MINUTE = 60.0


@dataclass
class _Baseline:
    mean: float
    var: float
    first_end: float
    streak: int = 0


class EwmaDetector(Detector):
    name = "ewma_rate"

    def __init__(self, cfg: Ewma, conf_cfg: ConfidenceCfg, window_s: int) -> None:
        self._cfg = cfg
        self._conf = conf_cfg
        self._window_s = window_s
        self._base: dict[str, _Baseline] = {}

    def update(self, window: WindowFeatures) -> Anomaly | None:
        span = window.window_end - window.window_start
        if span < self._window_s:
            return None  # partial window at the start: too noisy, ignore it

        x = window.conn_count * SECONDS_PER_MINUTE / span
        b = self._base.get(window.src)
        if b is None:
            self._base[window.src] = _Baseline(mean=x, var=0.0, first_end=window.window_end)
            return None

        std = math.sqrt(b.var)
        z = (x - b.mean) / max(std, self._cfg.std_floor)
        warming = window.window_end - b.first_end < self._cfg.warmup_s

        if not warming and z > self._cfg.z_threshold:
            b.streak += 1                       # baseline stays frozen
            if b.streak < self._cfg.consecutive_windows:
                return None
            flagged = b.streak - self._cfg.consecutive_windows + 1
            return Anomaly(
                id=f"{self.name}:{window.src}:{window.window_end:g}",
                device_id=window.src,
                rule=self.name,
                magnitude=min(1.0, max(0.0, z / self._cfg.z_for_full_magnitude)),
                confidence=confidence(flagged, False, self._conf),
                observed=x,
                baseline=b.mean,
                z=z,
                window_start=window.window_start,
                window_end=window.window_end,
                reasons=[
                    (
                        f"connection rate {x:.0f}/min is {z:.1f} standard deviations above "
                        f"the learned {b.mean:.0f}/min"
                    ),
                    f"above the threshold for {b.streak} windows in a row",
                ],
            )

        b.streak = 0
        self._learn(b, x)
        return None

    def _learn(self, b: _Baseline, x: float) -> None:
        a = self._cfg.alpha
        diff = x - b.mean
        incr = a * diff
        b.mean += incr
        b.var = (1 - a) * (b.var + diff * incr)

    def reset(self) -> None:
        self._base.clear()

    def get_state(self) -> dict[str, Any]:
        return {
            src: {"mean": b.mean, "var": b.var, "streak": b.streak}
            for src, b in self._base.items()
        }