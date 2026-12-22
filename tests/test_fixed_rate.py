from pathlib import Path

import pytest

from core.config import load_config
from core.schemas import WindowFeatures
from detection.fixed_rate import FixedRateDetector
from detection.windowing import Windower
from traffic.scenario import load_scenario
from traffic.simulator import Simulator

ROOT = Path(__file__).resolve().parent.parent
CFG = load_config()
LIMIT = CFG.detectors.fixed_rate.max_conns_per_min


def make():
    return FixedRateDetector(CFG.detectors.fixed_rate, CFG.detectors.confidence)


def win(conns, src="A", start=0.0, end=60.0):
    return WindowFeatures(
        src=src, window_start=start, window_end=end, conn_count=conns,
        packets_per_s=0.0, bytes_per_s=0.0, distinct_dsts=1, distinct_ports=1,
        syn_ratio=0.0, failed_conns=0,
    )


def test_at_the_limit_is_not_flagged():
    assert make().update(win(int(LIMIT))) is None


def test_above_limit_is_flagged():
    a = make().update(win(int(LIMIT * 1.5)))
    assert a is not None
    assert a.rule == "fixed_rate"
    assert a.device_id == "A"
    assert a.observed == pytest.approx(LIMIT * 1.5)
    assert a.baseline == LIMIT
    assert a.magnitude == pytest.approx(0.75)   # 1.5x limit, full magnitude at 2x
    assert a.confidence == 60
    assert a.reasons


def test_confidence_grows_with_consecutive_windows():
    d = make()
    conf = [d.update(win(int(LIMIT * 1.5), start=i, end=60.0 + i)).confidence for i in range(4)]
    assert conf == [60, 80, 95, 95]


def test_streak_resets_when_rate_drops():
    d = make()
    d.update(win(int(LIMIT * 1.5)))
    d.update(win(int(LIMIT * 1.5), start=1, end=61))
    assert d.update(win(10, start=2, end=62)) is None
    assert d.update(win(int(LIMIT * 1.5), start=3, end=63)).confidence == 60


def test_partial_window_is_scaled_per_minute():
    # 10 s of data with 3x the limit's connection rate
    a = make().update(win(int(LIMIT * 3 * 10 / 60), end=10.0))
    assert a is not None and a.magnitude == 1.0


def test_reset_clears_state():
    d = make()
    d.update(win(int(LIMIT * 1.5)))
    d.reset()
    assert d.get_state() == {"streak": {}}


def test_normal_s0_traffic_is_not_flagged():
    flows = Simulator(CFG, load_scenario(ROOT / "scenarios" / "S0.yaml"), seed=1)
    d = make()
    rate_window = CFG.windows.rate_window_s
    full = [w for w in Windower(rate_window, CFG.windows.tick_s).process(flows)
            if w.window_end - w.window_start == rate_window]
    assert len(full) > 100
    assert [a for a in map(d.update, full) if a] == []