"""Discrete-time simulator: per-host Poisson rates with a slow diurnal wobble."""
from __future__ import annotations

import math
from collections.abc import Iterator

from core.config import Config
from core.schemas import FlowRecord, Rule
from traffic.scenario import Scenario
from traffic.seeding import SeedManager
from traffic.source import TrafficSource


class Simulator(TrafficSource):
    def __init__(self, cfg: Config, scenario: Scenario, seed: int | None = None) -> None:
        self._cfg = cfg
        self._sc = scenario
        self._seed = cfg.seed if seed is None else seed
        self._rules: list[Rule] = []

    def apply_rule(self, rule: Rule) -> None:
        # Stored only for now. Week 5: matching flows get removed from __iter__.
        self._rules.append(rule)

    def __iter__(self) -> Iterator[FlowRecord]:
        sc = self._sc
        tick = self._cfg.windows.tick_s
        seeds = SeedManager(self._seed)
        hosts = sorted(sc.hosts, key=lambda h: h.id)
        rngs = {h.id: seeds.rng(f"host:{h.id}") for h in hosts}

        for step in range(sc.duration_s // tick):
            t0 = step * tick
            wobble = 1 + sc.diurnal_amplitude * math.sin(math.tau * t0 / sc.diurnal_period_s)
            batch: list[FlowRecord] = []
            for h in hosts:
                rng = rngs[h.id]
                for _ in range(int(rng.poisson(h.rate_per_s * wobble * tick))):
                    srv = sc.servers[int(rng.integers(len(sc.servers)))]
                    batch.append(
                        FlowRecord(
                            ts=t0 + float(rng.random()) * tick,
                            src=h.ip,
                            dst=srv.ip,
                            proto="tcp",
                            sport=int(rng.integers(sc.ephemeral_port_min, sc.ephemeral_port_max + 1)),
                            dport=srv.ports[int(rng.integers(len(srv.ports)))],
                            bytes=max(1, int(rng.exponential(sc.mean_bytes))),
                            packets=max(1, int(rng.exponential(sc.mean_packets))),
                            tcp_flags="PA",
                            direction="out",
                            scenario_id=sc.scenario_id,
                            label="normal",
                            is_legit=True,
                        )
                    )
            batch.sort(key=lambda f: f.ts)
            yield from batch