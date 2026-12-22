"""OSI mapper: detector name -> primary layer, related layers, allowed actions."""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from core.schemas import ActionType

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "config" / "osi.yaml"
OSI_LAYERS = ("L1", "L2", "L3", "L4", "L5", "L6", "L7")


class OsiEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    primary: str
    related: list[str] = Field(default_factory=list)
    allowed_actions: list[ActionType] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_layers(self):
        for layer in [self.primary, *self.related]:
            if layer not in OSI_LAYERS:
                raise ValueError(f"unknown OSI layer {layer}")
        if self.primary in self.related:
            raise ValueError("primary layer must not also be listed as related")
        return self


class OsiMap:
    def __init__(self, entries: dict[str, OsiEntry]) -> None:
        self._entries = entries

    def get(self, detector: str) -> OsiEntry:
        if detector not in self._entries:
            raise KeyError(f"detector '{detector}' has no row in osi.yaml")
        return self._entries[detector]

    def names(self) -> list[str]:
        return sorted(self._entries)


def load_osi(path: Path | str = DEFAULT_PATH) -> OsiMap:
    data = yaml.safe_load(Path(path).read_text())
    return OsiMap({name: OsiEntry(**row) for name, row in data["detectors"].items()})