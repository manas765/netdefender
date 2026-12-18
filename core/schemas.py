"""Typed records owned by Member B (Incident risk part). Frozen end of week 1; changes need all-three PR approval."""
from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Level(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class RiskInputs(BaseModel):
    """All four inputs, 0..100. Stored with every incident."""
    model_config = ConfigDict(frozen=True)

    likelihood: float = Field(ge=0, le=100)   # L = detector magnitude x 100
    confidence: float = Field(ge=0, le=100)   # C from FR3
    asset: float = Field(ge=0, le=100)        # A lookup
    impact: float = Field(ge=0, le=100)       # I potential impact (action independent)


class RiskResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    inputs: RiskInputs
    score: float = Field(ge=0, le=100)        # unrounded
    severity: Severity


class RiskWeights(BaseModel):
    model_config = ConfigDict(frozen=True)

    likelihood: float = Field(ge=0, le=1)
    confidence: float = Field(ge=0, le=1)
    asset: float = Field(ge=0, le=1)
    impact: float = Field(ge=0, le=1)

    @model_validator(mode="after")
    def _sum_to_one(self):
        total = self.likelihood + self.confidence + self.asset + self.impact
        if abs(total - 1.0) > 1e-9:
            raise ValueError(f"risk weights must sum to 1, got {total}")
        return self


class BandEdges(BaseModel):
    model_config = ConfigDict(frozen=True)

    low: float
    medium: float
    high: float

    @model_validator(mode="after")
    def _ordered(self):
        if not (0 <= self.low < self.medium < self.high <= 100):
            raise ValueError("band edges must satisfy 0 <= low < medium < high <= 100")
        return self


class ImpactRow(BaseModel):
    model_config = ConfigDict(frozen=True)

    max_dependents: int | None = Field(default=None, ge=0)
    level: Level


class RiskConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    weights: RiskWeights
    band_edges: BandEdges
    asset_criticality: dict[Level, float]
    impact_table: list[ImpactRow]
    impact_levels: dict[Level, float]

    @model_validator(mode="after")
    def _check_tables(self):
        if set(self.asset_criticality) != set(Level) or set(self.impact_levels) != set(Level):
            raise ValueError("asset_criticality and impact_levels need LOW, MEDIUM and HIGH")
        rows = self.impact_table
        if not rows or rows[-1].max_dependents is not None:
            raise ValueError("last impact_table row must have max_dependents: null")
        bounds = [r.max_dependents for r in rows[:-1]]
        if any(b is None for b in bounds) or bounds != sorted(bounds):
            raise ValueError("impact_table bounds must be ascending, null only on the last row")
        return self
