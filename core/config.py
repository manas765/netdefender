"""Config loader. defaults.yaml -> pydantic models. Bad config crashes at start-up."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from core.schemas import RiskConfig

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "config" / "defaults.yaml"


class Windows(BaseModel):
    model_config = ConfigDict(frozen=True)
    tick_s: int = Field(ge=1)
    rate_window_s: int = Field(ge=1)
    scan_window_s: int = Field(ge=1)


class FixedRate(BaseModel):
    model_config = ConfigDict(frozen=True)
    max_conns_per_min: float = Field(gt=0)
    full_magnitude_multiple: float = Field(gt=1)


class Ewma(BaseModel):
    model_config = ConfigDict(frozen=True)
    alpha: float = Field(gt=0, le=1)
    z_threshold: float = Field(gt=0)
    consecutive_windows: int = Field(ge=1)
    warmup_s: int = Field(ge=0)
    std_floor: float = Field(gt=0)
    z_for_full_magnitude: float = Field(gt=0)


class PortScan(BaseModel):
    model_config = ConfigDict(frozen=True)
    distinct_ports_threshold: int = Field(ge=1)
    syn_only_ports_threshold: int = Field(ge=1)
    syn_only_ratio: float = Field(gt=0, le=1)


class ConfidenceCfg(BaseModel):
    model_config = ConfigDict(frozen=True)
    one_window: float = Field(ge=0, le=100)
    two_windows: float = Field(ge=0, le=100)
    three_plus_windows: float = Field(ge=0, le=100)
    benign_burst_penalty: float = Field(ge=0, le=100)


class Detectors(BaseModel):
    model_config = ConfigDict(frozen=True)
    fixed_rate: FixedRate
    ewma: Ewma
    port_scan: PortScan
    confidence: ConfidenceCfg


class Config(BaseModel):
    # extra="allow": B's sections (impact, selector, approval, safe_mode) pass through untouched
    model_config = ConfigDict(extra="allow")

    seed: int = Field(ge=0)
    windows: Windows
    detectors: Detectors
    risk: RiskConfig

    def sha256(self) -> str:
        blob = json.dumps(self.model_dump(mode="json"), sort_keys=True).encode()
        return hashlib.sha256(blob).hexdigest()


def load_config(path: Path | str = DEFAULT_PATH) -> Config:
    data = yaml.safe_load(Path(path).read_text())
    return Config(**data)