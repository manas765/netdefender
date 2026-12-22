from pathlib import Path

from core.config import load_config
from traffic.scenario import load_scenario
from traffic.seeding import SeedManager
from traffic.simulator import Simulator

S0 = Path(__file__).resolve().parent.parent / "scenarios" / "S0.yaml"


def test_same_seed_same_name_same_numbers():
    a = SeedManager(7).rng("x").random(5)
    b = SeedManager(7).rng("x").random(5)
    assert (a == b).all()


def test_different_names_differ():
    a = SeedManager(7).rng("x").random(5)
    b = SeedManager(7).rng("y").random(5)
    assert not (a == b).all()


def test_same_seed_gives_identical_flows():
    cfg, sc = load_config(), load_scenario(S0)
    one = [f.model_dump() for f in Simulator(cfg, sc, seed=1)]
    two = [f.model_dump() for f in Simulator(cfg, sc, seed=1)]
    assert len(one) > 0
    assert one == two


def test_iterating_twice_gives_same_flows():
    sim = Simulator(load_config(), load_scenario(S0), seed=1)
    assert [f.model_dump() for f in sim] == [f.model_dump() for f in sim]


def test_different_seed_gives_different_flows():
    cfg, sc = load_config(), load_scenario(S0)
    one = [f.model_dump() for f in Simulator(cfg, sc, seed=1)]
    two = [f.model_dump() for f in Simulator(cfg, sc, seed=2)]
    assert one != two


def test_adding_a_host_does_not_change_other_hosts():
    cfg, sc = load_config(), load_scenario(S0)
    extra = sc.hosts[0].model_copy(update={"id": "h9", "ip": "10.0.0.9"})
    bigger = sc.model_copy(update={"hosts": [*sc.hosts, extra]})
    base = [f.model_dump() for f in Simulator(cfg, sc, seed=1) if f.src == "10.0.0.1"]
    more = [f.model_dump() for f in Simulator(cfg, bigger, seed=1) if f.src == "10.0.0.1"]
    assert base == more