import pathlib

import pytest
import yaml

from impact.engine import ImpactConfig, PathImpactModel
from impact.topology import load_topology

ROOT = pathlib.Path(__file__).resolve().parents[1]
# lab_small services: web-frontend 80, db-gateway 90, auth 70, lab-feed 30 -> total 270


@pytest.fixture()
def model():
    cfg = ImpactConfig.model_validate(yaml.safe_load((ROOT / "config/defaults.yaml").read_text())["impact"])
    return PathImpactModel(load_topology(ROOT / "topology/lab_small.yaml"), cfg)


def test_isolate_provider_breaks_its_service(model):
    r = model.isolate("db-01")
    assert r.affected_services == ["db-gateway"]
    assert r.disruption == pytest.approx(100 * 90 / 270)
    assert not r.alt_path_available


def test_isolate_suspect_device(model):
    r = model.isolate("dev-lab-01")
    assert r.affected_services == ["lab-feed"]
    assert r.disruption == pytest.approx(100 * 30 / 270)
    assert r.affected_nodes == ["client-01", "sw-01", "sw-02", "web-01"]


def test_isolate_switch_with_alternate_path_is_discounted(model):
    r = model.isolate("sw-01")
    assert r.alt_path_available
    assert r.affected_services == ["web-frontend"]
    assert r.disruption == pytest.approx(100 * 0.25 * 80 / 270)


def test_isolate_shared_provider_counts_only_what_it_provides(model):
    r = model.isolate("web-01")
    assert r.affected_services == ["web-frontend"]  # not db-gateway, auth, lab-feed (web-01 is their client)
    assert r.disruption == pytest.approx(100 * 80 / 270)


def test_isolate_pure_client_breaks_nothing(model):
    r = model.isolate("client-01")
    assert r.affected_services == [] and r.disruption == 0


def test_restrict_formula(model):
    r = model.restrict("dev-lab-01", matching_legit=10, total_legit=100)
    assert r.disruption == pytest.approx(10 + 1.0)
    assert model.restrict("dev-lab-01", 0, 0).disruption == pytest.approx(1.0)


def test_restrict_rejects_bad_counts(model):
    with pytest.raises(ValueError):
        model.restrict("dev-lab-01", 5, 3)


def test_monitor_is_overhead_only(model):
    assert model.monitor("dev-lab-01").disruption == pytest.approx(0.0)


def test_isolate_is_cached(model):
    assert model.isolate("db-01") is model.isolate("db-01")


def test_unknown_target(model):
    with pytest.raises(KeyError):
        model.isolate("ghost")


def test_disruption_bounded_for_every_node(model):
    for n in model._topo.graph.nodes:
        assert 0 <= model.isolate(n).disruption <= 100