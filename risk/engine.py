"""Risk engine: R = wL*L + wC*C + wA*A + wI*I. A prioritisation heuristic, not a probability."""
from __future__ import annotations

from core.schemas import Level, RiskConfig, RiskInputs, RiskResult, Severity

SCORE_MIN, SCORE_MAX = 0.0, 100.0  # fixed 0..100 scale, not a tunable


def asset_score(level: Level, cfg: RiskConfig) -> float:
    return cfg.asset_criticality[level]


def impact_score(dependent_count: int, cfg: RiskConfig) -> float:
    """Potential impact I from dependent-set size via the config threshold table."""
    if dependent_count < 0:
        raise ValueError("dependent_count must be >= 0")
    for row in cfg.impact_table:
        if row.max_dependents is None or dependent_count <= row.max_dependents:
            return cfg.impact_levels[row.level]
    raise AssertionError("unreachable: validated table ends with an open row")


def severity_for(score: float, cfg: RiskConfig) -> Severity:
    """Bands on the unrounded score."""
    e = cfg.band_edges
    if score <= e.low:
        return Severity.LOW
    if score <= e.medium:
        return Severity.MEDIUM
    if score <= e.high:
        return Severity.HIGH
    return Severity.CRITICAL


def compute_risk(inputs: RiskInputs, cfg: RiskConfig) -> RiskResult:
    w = cfg.weights
    score = (
        w.likelihood * inputs.likelihood
        + w.confidence * inputs.confidence
        + w.asset * inputs.asset
        + w.impact * inputs.impact
    )
    score = min(max(score, SCORE_MIN), SCORE_MAX)  # guards float error only
    return RiskResult(inputs=inputs, score=score, severity=severity_for(score, cfg))

