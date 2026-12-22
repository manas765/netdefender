"""TrafficSource interface. Simulator and PCAP reader both implement it."""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator

from core.schemas import FlowRecord, Rule


class TrafficSource(ABC):
    @abstractmethod
    def __iter__(self) -> Iterator[FlowRecord]:
        """Yield flows in time order. Iterating twice gives the same flows."""

    @abstractmethod
    def apply_rule(self, rule: Rule) -> None:
        """Make matching flows disappear (so verification can measure a real effect)."""