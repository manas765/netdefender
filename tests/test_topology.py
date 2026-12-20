import pathlib

import pytest
import yaml
from pydantic import ValidationError

from impact.topology import Topology, load_topology

PATH = pathlib.Path(__file__).resolve().parents[1] / "topology" / "lab_small.yaml"


@pytest.fixture(scope="module")
def lt():
    return load_topology(PATH)


def test_loads_and_hashes(lt):
    assert len(lt.version) == 64
    assert lt.version == load_topology(PATH).version


def test_dependents_follow_verified_edges_only(lt):
    assert lt.dependents("db-01") == {"web-01", "sw-01", "sw-02", "client-01"}
    # observed edge dev-lab-01 -> db-01 must not make db-01 depend on the lab device
    assert "db-01" not in lt.dependents("dev-lab-01")
    assert lt.dependents("client-01") == set()


def test_dependent_count(lt):
    assert lt.dependent_count("sw-01") == 1
    assert lt.dependent_count("dev-lab-01") == 4


def test_protected(lt):
    assert lt.is_protected("web-01")
    assert not lt.is_protected("dev-lab-01")


def test_unknown_node_raises(lt):
    with pytest.raises(KeyError):
        lt.dependents("nope")


def _raw():
    return yaml.safe_load(PATH.read_text())


def test_rejects_unknown_edge_node():
    raw = _raw()
    raw["edges"].append({"src": "ghost", "dst": "web-01", "kind": "verified", "weight": 1.0})
    with pytest.raises(ValidationError):
        Topology.model_validate(raw)


def test_rejects_duplicate_nodes():
    raw = _raw()
    raw["nodes"].append(raw["nodes"][0])
    with pytest.raises(ValidationError):
        Topology.model_validate(raw)


def test_rejects_bad_service_ref():
    raw = _raw()
    raw["services"][0]["provider"] = "ghost"
    with pytest.raises(ValidationError):
        Topology.model_validate(raw)


def test_rejects_self_loop():
    raw = _raw()
    raw["edges"].append({"src": "web-01", "dst": "web-01", "kind": "verified", "weight": 1.0})
    with pytest.raises(ValidationError):
        Topology.model_validate(raw)