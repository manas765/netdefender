"""Confidence ladder from FR3. A heuristic, not a probability."""
from __future__ import annotations

from core.config import ConfidenceCfg


def confidence(consecutive: int, benign_burst: bool, cfg: ConfidenceCfg) -> float:
    if consecutive < 1:
        raise ValueError("consecutive flagged windows must be at least 1")
    if consecutive == 1:
        score = cfg.one_window
    elif consecutive == 2:
        score = cfg.two_windows
    else:
        score = cfg.three_plus_windows
    if benign_burst:
        score -= cfg.benign_burst_penalty
    return max(0.0, score)