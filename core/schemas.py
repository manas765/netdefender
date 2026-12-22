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


# ---------------------------------------------------------------------------
# Member B records: Incident, ActionCandidate, Decision, Rule, Outcome
# ---------------------------------------------------------------------------


class ActionType(str, Enum):
    MONITOR = "MONITOR"
    RESTRICT = "RESTRICT"
    ISOLATE = "ISOLATE"


class DecisionState(str, Enum):
    RECOMMENDED = "RECOMMENDED"
    SIMULATED = "SIMULATED"
    APPROVED = "APPROVED"
    APPLIED = "APPLIED"
    VERIFYING = "VERIFYING"
    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    ROLLED_BACK = "ROLLED_BACK"


class OutcomeResult(str, Enum):
    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class Incident(BaseModel):
    """Produced by B (risk engine). Consumed by B and C."""
    model_config = ConfigDict(frozen=True)

    id: str
    device_id: str
    anomaly_id: str
    layer: str                       # primary OSI layer from the mapper, e.g. "L4"
    created_ts: float
    risk: RiskResult                 # all four inputs, score, severity


class ActionCandidate(BaseModel):
    """One row of the selector's candidate table. D is disruption, never 'impact'."""
    model_config = ConfigDict(frozen=True)

    action: ActionType
    rr: float = Field(ge=0, le=1)                # risk-reduction prior or calibrated
    disruption: float = Field(ge=0, le=100)      # D(a)
    residual_risk: float = Field(ge=0, le=100)   # R * (1 - rr)
    affected_services: list[str] = Field(default_factory=list)
    alt_path_available: bool = False
    feasible: bool
    rejected_reason: str | None = None


class Decision(BaseModel):
    """Produced by B (selector). Consumed by C (defence view) and experiments."""
    model_config = ConfigDict(frozen=True)

    id: str
    incident_id: str
    candidates: list[ActionCandidate]
    chosen: ActionType | None = None
    alternative: ActionType | None = None
    explanation: str
    manual_review: bool = False
    state: DecisionState = DecisionState.RECOMMENDED


class Rule(BaseModel):
    """Enumerated action with validated params. The frontend can never send shell or firewall strings."""
    model_config = ConfigDict(frozen=True)

    id: str
    incident_id: str
    action: ActionType
    target_device: str
    dst_device: str | None = None
    proto: str | None = None
    dport: int | None = Field(default=None, ge=0, le=65535)
    rate_limit_pps: float | None = Field(default=None, gt=0)


class Outcome(BaseModel):
    """Produced by B (verifier). Never SUCCESS from risk reduction alone."""
    model_config = ConfigDict(frozen=True)

    incident_id: str
    rule_id: str
    result: OutcomeResult
    risk_before: float = Field(ge=0, le=100)
    risk_after: float = Field(ge=0, le=100)
    risk_reduction_pct: float
    availability_pct: float = Field(ge=0, le=100)
    stable: bool
    windows_observed: int = Field(ge=0)
    rolled_back: bool = False
    
# Member A records: FlowRecord, WindowFeatures, Anomaly

# ---------------------------------------------------------------------------


class FlowRecord(BaseModel):
    """Produced by A (simulator or PCAP). label and is_legit are evaluation only; detectors never read them."""
    model_config = ConfigDict(frozen=True)

    ts: float
    src: str
    dst: str
    proto: str
    sport: int = Field(ge=0, le=65535)
    dport: int = Field(ge=0, le=65535)
    bytes: int = Field(ge=0)
    packets: int = Field(ge=0)
    tcp_flags: str = ""
    direction: str
    scenario_id: str
    label: str | None = None         # evaluation only
    is_legit: bool | None = None     # evaluation only


class WindowFeatures(BaseModel):
    """Produced by A (windowing) for one source and one window."""
    model_config = ConfigDict(frozen=True)

    src: str
    window_start: float
    window_end: float
    conn_count: int = Field(ge=0)
    packets_per_s: float = Field(ge=0)
    bytes_per_s: float = Field(ge=0)
    distinct_dsts: int = Field(ge=0)
    distinct_ports: int = Field(ge=0)
    syn_ratio: float = Field(ge=0, le=1)
    failed_conns: int = Field(ge=0)


class Anomaly(BaseModel):
    """Produced by A (detectors). Consumed by B (risk) and C (dashboard)."""
    model_config = ConfigDict(frozen=True)

    id: str
    device_id: str
    rule: str                        # "fixed_rate", "ewma_rate", "port_scan"
    magnitude: float = Field(ge=0, le=1)      # becomes L = magnitude x 100
    confidence: float = Field(ge=0, le=100)   # heuristic, not a probability
    observed: float
    baseline: float | None = None
    z: float | None = None
    new_destinations: list[str] = Field(default_factory=list)
    window_start: float
    window_end: float
    reasons: list[str] = Field(default_factory=list)   # feeds the Why-flagged view