from pathlib import Path

import pytest
from pydantic import ValidationError

from core.config import load_config
from traffic.scenario import Scenario, load_scenario
from traffic.simulator import Simulator

ROOT = Path(__file__).resolve().parent.parent
CFG = load_config()


def scen(name):
    return load_scenario(ROOT / "scenarios" / f"{name}.yaml")


def flows(name, seed=1):
    return list(Simulator(CFG, scen(name), seed=seed))


def test_s1_and_s2_load():
    assert scen("S1").injectors[0].kind == "rate_spike"
    assert scen("S2").injectors[0].kind == "port_scan"
    assert scen("S0").injectors == []


def test_unknown_host_in_injector_fails():
    data = scen("S1").model_dump()
    data["injectors"][0]["src"] = "nope"
    with pytest.raises(ValidationError):
        Scenario(**data)


def test_port_scan_missing_fields_fails():
    data = scen("S2").model_dump()
    data["injectors"][0]["probe_bytes"] = None
    with pytest.raises(ValidationError):
        Scenario(**data)


def test_rate_spike_multiplies_the_rate():
    spec = scen("S1").injectors[0]
    h1 = [f for f in flows("S1") if f.src == "10.0.0.1"]
    before = sum(1 for f in h1 if spec.start_s - spec.duration_s <= f.ts < spec.start_s)
    during = sum(1 for f in h1 if spec.start_s <= f.ts < spec.start_s + spec.duration_s)
    assert during > 3 * before


def test_flows_before_the_attack_are_normal():
    for name in ("S1", "S2"):
        start = scen(name).injectors[0].start_s
        early = [f for f in flows(name) if f.ts < start]
        assert early
        assert all(f.label == "normal" and f.is_legit for f in early)


def test_rate_spike_flows_are_labelled():
    attack = [f for f in flows("S1") if f.label != "normal"]
    assert attack
    assert all(f.label == "rate_spike" and f.is_legit is False for f in attack)
    assert all(f.src == "10.0.0.1" for f in attack)


def test_port_scan_probes_are_distinct_and_syn_only():
    probes = [f for f in flows("S2") if f.label == "port_scan"]
    assert len(probes) > 20
    assert all(f.tcp_flags == "S" and f.is_legit is False for f in probes)
    assert all(f.src == "10.0.0.1" and f.dst == "10.0.1.1" for f in probes)
    ports = [f.dport for f in probes]
    assert len(set(ports)) == len(ports)


def test_attack_scenarios_are_deterministic():
    for name in ("S1", "S2"):
        assert [f.model_dump() for f in flows(name)] == [f.model_dump() for f in flows(name)]