"""Scenario file models and loader."""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field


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


def load_scenario(path: Path | str) -> Scenario:
    return Scenario(**yaml.safe_load(Path(path).read_text()))