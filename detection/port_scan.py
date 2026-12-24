"""Detector B: many distinct destination ports from one source in the scan window."""
from __future__ import annotations

from typing import Any

from core.config import ConfidenceCfg, PortScan
from core.schemas import Anomaly, WindowFeatures
from detection.base import Detector
from detection.confidence import confidence


class PortScanDetector(Detector):
    name = "port_scan"

    def __init__(self, cfg: PortScan, conf_cfg: ConfidenceCfg) -> None:
        self._cfg = cfg
        self._conf = conf_cfg
        self._streak: dict[str, int] = {}

    def update(self, window: WindowFeatures) -> Anomaly | None:
        cfg = self._cfg
        ports = window.distinct_ports
        extra: list[str] = []

        if ports > cfg.distinct_ports_threshold:
            threshold = cfg.distinct_ports_threshold
        elif window.syn_ratio >= cfg.syn_only_ratio and ports > cfg.syn_only_ports_threshold:
            threshold = cfg.syn_only_ports_threshold
            extra.append(f"{window.syn_ratio:.0%} of connections were SYN-only")
        else:
            self._streak.pop(window.src, None)
            return None

        n = self._streak.get(window.src, 0) + 1
        self._streak[window.src] = n
        span = window.window_end - window.window_start
        headline = f"{ports} distinct ports in {span:.0f} s, limit is {threshold}"
        return Anomaly(
            id=f"{self.name}:{window.src}:{window.window_end:g}",
            device_id=window.src,
            rule=self.name,
            magnitude=min(1.0, ports / threshold),
            confidence=confidence(n, False, self._conf),
            observed=float(ports),
            baseline=float(threshold),
            window_start=window.window_start,
            window_end=window.window_end,
            reasons=[headline, *extra],
        )

    def reset(self) -> None:
        self._streak.clear()

    def get_state(self) -> dict[str, Any]:
        return {"streak": dict(self._streak)}