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
    return [a for w in windows if (a := detector.update(w))]


def test_s3_fixed_rate_catches_the_ramp_eventually():
    det = FixedRateDetector(CFG.detectors.fixed_rate, CFG.detectors.confidence)
    alerts = run("S3", det, RATE_S, full_only=True)
    assert alerts
    assert {a.device_id for a in alerts} == {"10.0.0.1"}


def test_s4_port_scan_detector_flags_the_mixed_attacker():
    det = PortScanDetector(CFG.detectors.port_scan, CFG.detectors.confidence)
    alerts = run("S4", det, SCAN_S)
    assert {a.device_id for a in alerts} == {"10.0.0.1"}


def test_s4_ewma_flags_the_mixed_attacker():
    det = EwmaDetector(CFG.detectors.ewma, CFG.detectors.confidence, RATE_S)
    alerts = run("S4", det, RATE_S)
    assert {a.device_id for a in alerts} == {"10.0.0.1"}


def test_s5_ewma_flags_the_harmless_burst_for_now():
    # This is a false positive. The "known benign burst" rule (next step) lowers its confidence.
    det = EwmaDetector(CFG.detectors.ewma, CFG.detectors.confidence, RATE_S)
    alerts = run("S5", det, RATE_S)
    assert alerts
    assert {a.device_id for a in alerts} == {"10.0.0.2"}