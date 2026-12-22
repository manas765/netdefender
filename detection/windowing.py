"""Sliding windows: flows in, one WindowFeatures per source per tick out.

Window covers [window_end - span, window_end). Each flow is added once and
removed once, so the cost per flow is O(1) amortised.
"""
from __future__ import annotations

from collections import Counter, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from core.schemas import FlowRecord, WindowFeatures

SYN_ONLY_FLAGS = "S"   # TCP flag letters are protocol facts, not tunable constants
RESET_FLAG = "R"


@dataclass(frozen=True)
class _Item:
    ts: float
    dst: str
    dport: int
    nbytes: int
    packets: int
    syn_only: bool
    failed: bool


def _dec(counter: Counter, key: object) -> None:
    counter[key] -= 1
    if counter[key] == 0:
        del counter[key]


class _SourceState:
    def __init__(self) -> None:
        self.items: deque[_Item] = deque()
        self.dsts: Counter = Counter()
        self.ports: Counter = Counter()
        self.nbytes = 0
        self.packets = 0
        self.syn_only = 0
        self.failed = 0

    def add(self, it: _Item) -> None:
        self.items.append(it)
        self.dsts[it.dst] += 1
        self.ports[it.dport] += 1
        self.nbytes += it.nbytes
        self.packets += it.packets
        self.syn_only += it.syn_only
        self.failed += it.failed

    def evict_before(self, cutoff: float) -> None:
        while self.items and self.items[0].ts < cutoff:
            it = self.items.popleft()
            _dec(self.dsts, it.dst)
            _dec(self.ports, it.dport)
            self.nbytes -= it.nbytes
            self.packets -= it.packets
            self.syn_only -= it.syn_only
            self.failed -= it.failed


class Windower:
    def __init__(self, window_s: int, tick_s: int) -> None:
        if window_s < 1 or tick_s < 1:
            raise ValueError("window_s and tick_s must be at least 1")
        self._window_s = window_s
        self._tick_s = tick_s
        self._states: dict[str, _SourceState] = {}

    def process(self, flows: Iterable[FlowRecord]) -> Iterator[WindowFeatures]:
        """Flows must arrive in time order (the simulator guarantees this)."""
        self._states = {}
        next_tick = self._tick_s
        for f in flows:
            while f.ts >= next_tick:
                yield from self._emit(next_tick)
                next_tick += self._tick_s
            self._add(f)
        yield from self._emit(next_tick)

    def _add(self, f: FlowRecord) -> None:
        flags = f.tcp_flags
        item = _Item(
            ts=f.ts,
            dst=f.dst,
            dport=f.dport,
            nbytes=f.bytes,
            packets=f.packets,
            syn_only=(flags == SYN_ONLY_FLAGS),
            failed=(RESET_FLAG in flags),
        )
        self._states.setdefault(f.src, _SourceState()).add(item)

    def _emit(self, t_end: int) -> Iterator[WindowFeatures]:
        span = min(self._window_s, t_end)
        start = t_end - span
        for src in sorted(self._states):
            st = self._states[src]
            st.evict_before(start)
            if not st.items:
                del self._states[src]
                continue
            n = len(st.items)
            yield WindowFeatures(
                src=src,
                window_start=float(start),
                window_end=float(t_end),
                conn_count=n,
                packets_per_s=st.packets / span,
                bytes_per_s=st.nbytes / span,
                distinct_dsts=len(st.dsts),
                distinct_ports=len(st.ports),
                syn_ratio=st.syn_only / n,
                failed_conns=st.failed,
            )