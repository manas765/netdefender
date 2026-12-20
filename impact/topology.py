"""Topology schema and loader. Edge A -> B means B depends on A; only verified edges count."""
from __future__ import annotations

import hashlib
import pathlib
from enum import Enum

import networkx as nx
import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class EdgeKind(str, Enum):
    OBSERVED = "observed"
    VERIFIED = "verified"


class Node(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    kind: str
    protected: bool = False


class Edge(BaseModel):
    model_config = ConfigDict(frozen=True)

    src: str
    dst: str
    kind: EdgeKind
    weight: float = Field(gt=0, le=1)


class Service(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    provider: str
    client: str
    criticality: float = Field(gt=0)


class Topology(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    nodes: list[Node]
    edges: list[Edge]
    services: list[Service]

    @model_validator(mode="after")
    def _consistent(self):
        ids = [n.id for n in self.nodes]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate node ids")
        known = set(ids)
        for e in self.edges:
            if e.src not in known or e.dst not in known:
                raise ValueError(f"edge {e.src}->{e.dst} references unknown node")
            if e.src == e.dst:
                raise ValueError(f"self-loop on {e.src}")
        sids = [s.id for s in self.services]
        if len(sids) != len(set(sids)):
            raise ValueError("duplicate service ids")
        for s in self.services:
            if s.provider not in known or s.client not in known:
                raise ValueError(f"service {s.id} references unknown node")
        return self


class LoadedTopology:
    """Topology plus its verified-edge graph and a version hash (cache key for the impact engine)."""

    def __init__(self, topo: Topology, version: str):
        self.topo = topo
        self.version = version
        self.graph = nx.DiGraph()
        self.graph.add_nodes_from(n.id for n in topo.nodes)
        for e in topo.edges:
            if e.kind is EdgeKind.VERIFIED:
                self.graph.add_edge(e.src, e.dst, weight=e.weight)

    def dependents(self, node_id: str) -> set[str]:
        """Nodes that (transitively) depend on node_id, over verified edges."""
        if node_id not in self.graph:
            raise KeyError(node_id)
        return nx.descendants(self.graph, node_id)

    def dependent_count(self, node_id: str) -> int:
        return len(self.dependents(node_id))

    def is_protected(self, node_id: str) -> bool:
        return any(n.protected for n in self.topo.nodes if n.id == node_id)


def load_topology(path: str | pathlib.Path) -> LoadedTopology:
    raw = pathlib.Path(path).read_bytes()
    topo = Topology.model_validate(yaml.safe_load(raw))
    return LoadedTopology(topo, hashlib.sha256(raw).hexdigest())