from pathlib import Path

from core.config import load_config
from detection.ewma import EwmaDetector
from detection.fixed_rate import FixedRateDetector
from detection.port_scan import PortScanDetector
from detection.windowing import Windower
from traffic.scenario import load_scenario
from traffic.simulator import Simulator

ROOT = Path(__file__).resolve().parent.parent
CFG = load_config()
TICK = CFG.windows.tick_s
RATE_S = CFG.windows.rate_window_s
SCAN_S = CFG.windows.scan_window_s


def run(name, detector, window_s, full_only=False):
    sc = load_scenario(ROOT / "scenarios" / f"{name}.yaml")
    windows = Windower(window_s, TICK).process(Simulator(CFG, sc, seed=1))
    if full_only:
        windows = (w for w in windows if w.window_end - w.window_start == window_s)
    return sc, [a for w in windows if (a := detector.update(w))]


def test_s1_ewma_flags_only_the_spiking_host():
    det = EwmaDetector(CFG.detectors.ewma, CFG.detectors.confidence, RATE_S)
    sc, alerts = run("S1", det, RATE_S)
    spec = sc.injectors[0]
    assert alerts
    assert {a.device_id for a in alerts} == {"10.0.0.1"}
    first = min(a.window_end for a in alerts)
    assert spec.start_s < first <= spec.start_s + spec.duration_s


def test_s1_fixed_rate_baseline_also_flags_the_spike():
    det = FixedRateDetector(CFG.detectors.fixed_rate, CFG.detectors.confidence)
    _, alerts = run("S1", det, RATE_S, full_only=True)
    assert alerts
    assert {a.device_id for a in alerts} == {"10.0.0.1"}


def test_s2_port_scan_flags_the_scanner_quickly():
    det = PortScanDetector(CFG.detectors.port_scan, CFG.detectors.confidence)
    sc, alerts = run("S2", det, SCAN_S)
    spec = sc.injectors[0]
    assert {a.device_id for a in alerts} == {"10.0.0.1"}
    first = min(a.window_end for a in alerts)
    assert spec.start_s < first <= spec.start_s + 2 * SCAN_S


def test_port_scan_detector_is_silent_without_a_scan():
    for name in ("S0", "S1"):
        det = PortScanDetector(CFG.detectors.port_scan, CFG.detectors.confidence)
        _, alerts = run(name, det, SCAN_S)
        assert alerts == []