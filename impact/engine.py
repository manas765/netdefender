"""Impact engine: per-action disruption D(a) on a 0..100 scale.

D is the consequence of a defence action on legitimate services. It is never the same field as the
potential impact I (risk input), which is action independent.
"""
from __future__ import annotations

from typing import Protocol

import networkx as nx
from pydantic import BaseModel, ConfigDict, Field

from core.schemas import ActionType
from impact.topology import LoadedTopology

D_MAX = 100.0  # fixed top of the disruption scale


class ImpactConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    monitor_overhead: float = Field(ge=0)
    restrict_rule_overhead: float = Field(ge=0)
    reroute_penalty: float = Field(ge=0, le=1)


class ImpactResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    action: ActionType
    target: str
    affected_nodes: list[str]
    affected_services: list[str]
    disruption: float = Field(ge=0, le=D_MAX)
    alt_path_available: bool


class ImpactModel(Protocol):
    """Swap-in point for a weighted propagation model later."""

    def isolate(self, target: str) -> ImpactResult: ...
    def restrict(self, target: str, matching_legit: float, total_legit: float) -> ImpactResult: ...
    def monitor(self, target: str) -> ImpactResult: ...


class PathImpactModel:
    """Path-existence simulation. Isolate results are cached per topology version (one O(V+E) pass)."""

    def __init__(self, topo: LoadedTopology, cfg: ImpactConfig):
        self._topo = topo
        self._cfg = cfg
        self._isolate_cache: dict[str, ImpactResult] = {}

    @property
    def topology_version(self) -> str:
        return self._topo.version

    def monitor(self, target: str) -> ImpactResult:
        self._require(target)
        return ImpactResult(
            action=ActionType.MONITOR, target=target, affected_nodes=[], affected_services=[],
            disruption=min(self._cfg.monitor_overhead, D_MAX), alt_path_available=False,
        )

    def restrict(self, target: str, matching_legit: float, total_legit: float) -> ImpactResult:
        """D = 100 * (legit flows matching the rule) / (all legit flows) + rule overhead."""
        self._require(target)
        if matching_legit < 0 or total_legit < 0 or matching_legit > total_legit:
            raise ValueError("need 0 <= matching_legit <= total_legit")
        share = D_MAX * matching_legit / total_legit if total_legit > 0 else 0.0
        d = min(share + self._cfg.restrict_rule_overhead, D_MAX)
        return ImpactResult(
            action=ActionType.RESTRICT, target=target, affected_nodes=[], affected_services=[],
            disruption=d, alt_path_available=False,
        )

    def isolate(self, target: str) -> ImpactResult:
        self._require(target)
        if target not in self._isolate_cache:
            self._isolate_cache[target] = self._compute_isolate(target)
        return self._isolate_cache[target]

    # -- internals ---------------------------------------------------------------------------

    def _require(self, target: str) -> None:
        if target not in self._topo.graph:
            raise KeyError(target)

    def _compute_isolate(self, target: str) -> ImpactResult:
        g: nx.DiGraph = self._topo.graph
        after = g.copy()
        after.remove_node(target)

        services = self._topo.topo.services
        total = sum(s.criticality for s in services)
        broken_weight = 0.0
        affected: list[str] = []
        rerouted = False

        for s in services:
            if s.client == target:
                continue  # isolating an endpoint breaks only services it provides (or carries)
            if s.provider == target:
                broken_weight += s.criticality
                affected.append(s.id)
                continue
            if not nx.has_path(g, s.provider, s.client):
                continue  # service was never reachable, so it is not active
            if nx.has_path(after, s.provider, s.client):
                if any(target in p for p in nx.all_shortest_paths(g, s.provider, s.client)):
                    broken_weight += self._cfg.reroute_penalty * s.criticality
                    affected.append(s.id)
                    rerouted = True
            else:
                broken_weight += s.criticality
                affected.append(s.id)

        d = D_MAX * broken_weight / total if total > 0 else 0.0
        return ImpactResult(
            action=ActionType.ISOLATE, target=target,
            affected_nodes=sorted(self._topo.dependents(target)),
            affected_services=sorted(affected),
            disruption=min(d, D_MAX), alt_path_available=rerouted,
        )