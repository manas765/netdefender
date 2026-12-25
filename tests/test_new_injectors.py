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


def test_new_scenarios_load():
    assert scen("S3").injectors[0].kind == "slow_ramp"
    assert scen("S4").injectors[0].kind == "mixed"
    assert scen("S5").injectors[0].kind == "benign_burst"


def test_slow_ramp_grows_over_time():
    spec = scen("S3").injectors[0]
    mid = spec.start_s + spec.duration_s / 2
    attack = [f for f in flows("S3") if f.label == "slow_ramp"]
    first = sum(1 for f in attack if f.ts < mid)
    second = sum(1 for f in attack if f.ts >= mid)
    assert first > 0
    assert second > 2 * first


def test_slow_ramp_flows_are_labelled_and_illegitimate():
    attack = [f for f in flows("S3") if f.label != "normal"]
    assert attack
    assert all(f.label == "slow_ramp" and f.is_legit is False for f in attack)
    assert all(f.src == "10.0.0.1" for f in attack)


def test_benign_burst_is_legitimate_traffic():
    burst = [f for f in flows("S5") if f.label != "normal"]
    assert burst
    assert all(f.label == "benign_burst" and f.is_legit is True for f in burst)
    assert all(f.src == "10.0.0.2" for f in burst)


def test_mixed_has_spike_and_scan_flows():
    mixed = [f for f in flows("S4") if f.label == "mixed"]
    syn = [f for f in mixed if f.tcp_flags == "S"]
    spike = [f for f in mixed if f.tcp_flags == "PA"]
    assert syn and spike
    assert all(f.is_legit is False and f.src == "10.0.0.1" for f in mixed)


def test_flows_before_the_event_are_normal():
    for name in ("S3", "S4", "S5"):
        start = scen(name).injectors[0].start_s
        early = [f for f in flows(name) if f.ts < start]
        assert early
        assert all(f.label == "normal" and f.is_legit for f in early)


def test_rate_kinds_need_a_multiplier():
    data = scen("S3").model_dump()
    data["injectors"][0]["rate_multiplier"] = None
    with pytest.raises(ValidationError):
        Scenario(**data)


def test_mixed_needs_the_scan_fields():
    data = scen("S4").model_dump()
    data["injectors"][0]["target"] = None
    with pytest.raises(ValidationError):
        Scenario(**data)


def test_new_scenarios_are_deterministic():
    for name in ("S3", "S4", "S5"):
        assert [f.model_dump() for f in flows(name)] == [f.model_dump() for f in flows(name)]