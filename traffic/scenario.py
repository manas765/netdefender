"""Scenario file models and loader."""
from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class HostSpec(BaseModel):
    model_config = ConfigDict(frozen=True)
    id: str
    ip: str
    rate_per_s: float = Field(ge=0)


class ServerSpec(BaseModel):
    model_config = ConfigDict(frozen=True)
    id: str
    ip: str
    ports: list[int] = Field(min_length=1)


RATE_KINDS = ("rate_spike", "slow_ramp", "benign_burst", "mixed")
SCAN_KINDS = ("port_scan", "mixed")

class InjectorSpec(BaseModel):
    """One attack (or one harmless burst), declared in scenario YAML."""
    model_config = ConfigDict(frozen=True)

    kind: Literal["rate_spike", "port_scan", "slow_ramp", "mixed", "benign_burst"]
    src: str                                   # host id of the attacker
    start_s: float = Field(ge=0)
    duration_s: float = Field(gt=0)
    # rate kinds. For slow_ramp this is the multiplier reached at the END of the ramp.
    rate_multiplier: float | None = Field(default=None, gt=1)
    # scan kinds
    target: str | None = None                  # server id
    scan_ports_per_s: float | None = Field(default=None, gt=0)
    probe_bytes: int | None = Field(default=None, ge=1)
    port_min: int | None = Field(default=None, ge=0, le=65535)
    port_max: int | None = Field(default=None, ge=0, le=65535)

    @model_validator(mode="after")
    def _check_fields(self):
        if self.kind in RATE_KINDS and self.rate_multiplier is None:
            raise ValueError(f"{self.kind} needs rate_multiplier")
        if self.kind in SCAN_KINDS:
            needed = {
                "target": self.target,
                "scan_ports_per_s": self.scan_ports_per_s,
                "probe_bytes": self.probe_bytes,
                "port_min": self.port_min,
                "port_max": self.port_max,
            }
            missing = [name for name, value in needed.items() if value is None]
            if missing:
                raise ValueError(f"{self.kind} needs {', '.join(missing)}")
            lo, hi = self.port_min, self.port_max
            if lo is not None and hi is not None and lo > hi:
                raise ValueError("port_min must not be above port_max")
        return self


class Scenario(BaseModel):
    model_config = ConfigDict(frozen=True)
    scenario_id: str
    duration_s: int = Field(ge=1)
    diurnal_amplitude: float = Field(ge=0, le=1)
    diurnal_period_s: float = Field(gt=0)
    mean_bytes: float = Field(gt=0)
    mean_packets: float = Field(gt=0)
    ephemeral_port_min: int = Field(ge=0, le=65535)
    ephemeral_port_max: int = Field(ge=0, le=65535)
    hosts: list[HostSpec] = Field(min_length=1)
    servers: list[ServerSpec] = Field(min_length=1)
    injectors: list[InjectorSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_injector_targets(self):
        host_ids = {h.id for h in self.hosts}
        server_ids = {s.id for s in self.servers}
        for inj in self.injectors:
            if inj.src not in host_ids:
                raise ValueError(f"injector src '{inj.src}' is not a host")
            if inj.kind in SCAN_KINDS and inj.target not in server_ids:
                raise ValueError(f"injector target '{inj.target}' is not a server")
        return self


def load_scenario(path: Path | str) -> Scenario:
    return Scenario(**yaml.safe_load(Path(path).read_text()))