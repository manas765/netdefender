"""Discrete-time simulator: per-host Poisson rates, a diurnal wobble and attack injectors."""
from __future__ import annotations

import math
from collections.abc import Iterator

import numpy as np

from core.config import Config
from core.schemas import FlowRecord, Rule
from traffic.scenario import RATE_KINDS, SCAN_KINDS, InjectorSpec, Scenario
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

    def _flow(
        self, rng: np.random.Generator, src_ip: str, t0: float, label: str, legit: bool
    ) -> FlowRecord:
        sc = self._sc
        tick = self._cfg.windows.tick_s
        srv = sc.servers[int(rng.integers(len(sc.servers)))]
        ts = t0 + float(rng.random()) * tick
        sport = int(rng.integers(sc.ephemeral_port_min, sc.ephemeral_port_max + 1))
        dport = srv.ports[int(rng.integers(len(srv.ports)))]
        return FlowRecord(
            ts=ts,
            src=src_ip,
            dst=srv.ip,
            proto="tcp",
            sport=sport,
            dport=dport,
            bytes=max(1, int(rng.exponential(sc.mean_bytes))),
            packets=max(1, int(rng.exponential(sc.mean_packets))),
            tcp_flags="PA",
            direction="out",
            scenario_id=sc.scenario_id,
            label=label,
            is_legit=legit,
        )

    def _scan_batch(
        self,
        rng: np.random.Generator,
        spec: InjectorSpec,
        src_ip: str,
        dst_ip: str,
        t0: float,
        probed: int,
    ) -> list[FlowRecord]:
        sc = self._sc
        tick = self._cfg.windows.tick_s
        pmin, pmax = spec.port_min, spec.port_max
        pps, nbytes = spec.scan_ports_per_s, spec.probe_bytes
        assert pmin is not None and pmax is not None and pps is not None and nbytes is not None
        span = pmax - pmin + 1
        out: list[FlowRecord] = []
        for k in range(int(rng.poisson(pps * tick))):
            out.append(
                FlowRecord(
                    ts=t0 + float(rng.random()) * tick,
                    src=src_ip,
                    dst=dst_ip,
                    proto="tcp",
                    sport=int(rng.integers(sc.ephemeral_port_min, sc.ephemeral_port_max + 1)),
                    dport=pmin + (probed + k) % span,   # sweeps ports in order
                    bytes=nbytes,
                    packets=1,
                    tcp_flags="S",
                    direction="out",
                    scenario_id=sc.scenario_id,
                    label=spec.kind,
                    is_legit=False,
                )
            )
        return out

    def __iter__(self) -> Iterator[FlowRecord]:
        sc = self._sc
        tick = self._cfg.windows.tick_s
        seeds = SeedManager(self._seed)
        hosts = sorted(sc.hosts, key=lambda h: h.id)
        host_by_id = {h.id: h for h in sc.hosts}
        server_by_id = {s.id: s for s in sc.servers}
        rngs = {h.id: seeds.rng(f"host:{h.id}") for h in hosts}
        inj_rngs = [seeds.rng(f"injector:{i}") for i in range(len(sc.injectors))]
        probed = [0] * len(sc.injectors)

        for step in range(sc.duration_s // tick):
            t0 = step * tick
            wobble = 1 + sc.diurnal_amplitude * math.sin(math.tau * t0 / sc.diurnal_period_s)
            batch: list[FlowRecord] = []

            for h in hosts:
                rng = rngs[h.id]
                for _ in range(int(rng.poisson(h.rate_per_s * wobble * tick))):
                    batch.append(self._flow(rng, h.ip, t0, "normal", True))

            for i, spec in enumerate(sc.injectors):
                if not (spec.start_s <= t0 < spec.start_s + spec.duration_s):
                    continue
                host = host_by_id[spec.src]
                rng = inj_rngs[i]
                legit = spec.kind == "benign_burst"

                if spec.kind in RATE_KINDS:
                    mult = spec.rate_multiplier
                    assert mult is not None
                    share = 1.0
                    if spec.kind == "slow_ramp":
                        share = (t0 - spec.start_s) / spec.duration_s
                    extra = (mult - 1) * share * host.rate_per_s * wobble * tick
                    for _ in range(int(rng.poisson(extra))):
                        batch.append(self._flow(rng, host.ip, t0, spec.kind, legit))

                if spec.kind in SCAN_KINDS:
                    assert spec.target is not None
                    target = server_by_id[spec.target]
                    probes = self._scan_batch(rng, spec, host.ip, target.ip, t0, probed[i])
                    probed[i] += len(probes)
                    batch.extend(probes)

            batch.sort(key=lambda f: f.ts)
            yield from batch