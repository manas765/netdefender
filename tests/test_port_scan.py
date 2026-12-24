from core.config import load_config
from core.schemas import WindowFeatures
from detection.port_scan import PortScanDetector

CFG = load_config()
PS = CFG.detectors.port_scan


def make():
    return PortScanDetector(PS, CFG.detectors.confidence)


def win(ports, syn=0.0, src="A", end=10.0):
    return WindowFeatures(
        src=src, window_start=end - 10, window_end=end, conn_count=ports,
        packets_per_s=0.0, bytes_per_s=0.0, distinct_dsts=1, distinct_ports=ports,
        syn_ratio=syn, failed_conns=0,
    )


def test_at_the_limit_is_not_flagged():
    assert make().update(win(PS.distinct_ports_threshold)) is None


def test_above_the_limit_is_flagged():
    a = make().update(win(PS.distinct_ports_threshold + 1))
    assert a is not None
    assert a.rule == "port_scan" and a.device_id == "A"
    assert a.magnitude == 1.0
    assert a.confidence == 60
    assert a.observed == PS.distinct_ports_threshold + 1
    assert a.reasons


def test_syn_only_path_uses_the_lower_limit():
    ports = PS.syn_only_ports_threshold + 1
    a = make().update(win(ports, syn=1.0))
    assert a is not None
    assert any("SYN-only" in r for r in a.reasons)


def test_syn_only_path_needs_syn_to_dominate():
    ports = PS.syn_only_ports_threshold + 1
    assert make().update(win(ports, syn=0.0)) is None
    assert make().update(win(PS.syn_only_ports_threshold, syn=1.0)) is None


def test_confidence_grows_with_consecutive_windows():
    d = make()
    big = PS.distinct_ports_threshold + 5
    conf = [d.update(win(big, end=10.0 + i)).confidence for i in range(4)]
    assert conf == [60, 80, 95, 95]


def test_streak_resets_when_the_scan_stops():
    d = make()
    big = PS.distinct_ports_threshold + 5
    d.update(win(big))
    d.update(win(big, end=11.0))
    assert d.update(win(2, end=12.0)) is None
    assert d.update(win(big, end=13.0)).confidence == 60


def test_reset_clears_state():
    d = make()
    d.update(win(PS.distinct_ports_threshold + 5))
    d.reset()
    assert d.get_state() == {"streak": {}}