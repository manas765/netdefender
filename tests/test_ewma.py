from pathlib import Path

import pytest

from core.config import load_config
from core.schemas import WindowFeatures
from detection.ewma import EwmaDetector
from detection.windowing import Windower
from traffic.scenario import load_scenario
from traffic.simulator import Simulator

ROOT = Path(__file__).resolve().parent.parent
CFG = load_config()
WINDOW_S = CFG.windows.rate_window_s


def make():
    return EwmaDetector(CFG.detectors.ewma, CFG.detectors.confidence, WINDOW_S)


def win(count, i, src="A", span=None):
    span = WINDOW_S if span is None else span
    end = float(WINDOW_S + i)
    return WindowFeatures(
        src=src, window_start=end - span, window_end=end, conn_count=count,
        packets_per_s=0.0, bytes_per_s=0.0, distinct_dsts=1, distinct_ports=1,
        syn_ratio=0.0, failed_conns=0,
    )


def learn_normal(d, n=400):
    for i in range(n):
        assert d.update(win(100 if i % 2 == 0 else 104, i)) is None


def test_update_formula_by_hand():
    a = CFG.detectors.ewma.alpha
    d = make()
    d.update(win(100, 0))
    d.update(win(110, 1))
    s = d.get_state()["A"]
    assert s["mean"] == pytest.approx(100 + a * 10)
    assert s["var"] == pytest.approx((1 - a) * a * 100)


def test_steady_traffic_is_never_flagged():
    learn_normal(make())


def test_spike_flagged_on_second_window_with_growing_confidence():
    d = make()
    learn_normal(d)
    mean_before = d.get_state()["A"]["mean"]
    out = [d.update(win(200, 400 + i)) for i in range(4)]
    assert out[0] is None
    assert [a.confidence for a in out[1:]] == [60, 80, 95]
    assert out[1].rule == "ewma_rate" and out[1].device_id == "A"
    assert out[1].magnitude == 1.0
    assert out[1].z > 3
    assert out[1].baseline == pytest.approx(mean_before)
    assert out[1].reasons
    assert d.get_state()["A"]["mean"] == pytest.approx(mean_before)   # frozen


def test_single_spike_window_is_not_enough():
    d = make()
    learn_normal(d)
    assert d.update(win(200, 400)) is None
    assert d.update(win(102, 401)) is None
    assert d.update(win(200, 402)) is None


def test_nothing_is_flagged_during_warmup():
    d = make()
    for i in range(10):
        d.update(win(100, i))
    for i in range(10, 13):
        assert d.update(win(500, i)) is None


def test_partial_windows_are_ignored():
    d = make()
    assert d.update(win(100, 0, span=10)) is None
    assert d.get_state() == {}


def test_reset_clears_everything():
    d = make()
    d.update(win(100, 0))
    d.reset()
    assert d.get_state() == {}


def test_normal_s0_traffic_is_not_flagged():
    flows = Simulator(CFG, load_scenario(ROOT / "scenarios" / "S0.yaml"), seed=1)
    d = make()
    alerts = [a for w in Windower(WINDOW_S, CFG.windows.tick_s).process(flows)
              if (a := d.update(w))]
    assert alerts == []