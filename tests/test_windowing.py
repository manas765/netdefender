from pathlib import Path

from core.config import load_config
from core.schemas import FlowRecord
from detection.windowing import Windower
from traffic.scenario import load_scenario
from traffic.simulator import Simulator

ROOT = Path(__file__).resolve().parent.parent


def flow(ts, src, dst, dport, nbytes, packets, flags):
    return FlowRecord(
        ts=ts, src=src, dst=dst, proto="tcp", sport=5000, dport=dport,
        bytes=nbytes, packets=packets, tcp_flags=flags, direction="out", scenario_id="T",
    )


def test_single_tick_features_by_hand():
    flows = [
        flow(0.1, "A", "X", 80, 100, 2, "S"),
        flow(0.5, "A", "X", 443, 200, 4, "PA"),
        flow(0.9, "A", "Y", 80, 300, 6, "R"),
        flow(1.2, "A", "X", 80, 1, 1, "PA"),   # only here to close tick 1
    ]
    first = next(iter(Windower(window_s=10, tick_s=1).process(flows)))
    assert first.window_start == 0.0 and first.window_end == 1.0
    assert first.conn_count == 3
    assert first.distinct_dsts == 2
    assert first.distinct_ports == 2
    assert first.packets_per_s == 12.0      # 12 packets / 1 s elapsed
    assert first.bytes_per_s == 600.0
    assert abs(first.syn_ratio - 1 / 3) < 1e-12
    assert first.failed_conns == 1


def test_old_flows_leave_the_window():
    flows = [flow(0.5, "A", "X", 80, 10, 1, "PA"), flow(7.5, "A", "X", 80, 10, 1, "PA")]
    ends = [w.window_end for w in Windower(window_s=5, tick_s=1).process(flows)
            if w.conn_count >= 1]
    # flow at 0.5 is inside the window for ticks 1..5, gone at 6 and 7, new flow shows at 8
    assert ends == [1.0, 2.0, 3.0, 4.0, 5.0, 8.0]


def test_sources_are_kept_separate():
    flows = [
        flow(0.2, "A", "X", 80, 10, 1, "PA"),
        flow(0.3, "B", "X", 80, 10, 1, "PA"),
        flow(0.4, "B", "X", 81, 10, 1, "PA"),
        flow(1.1, "A", "X", 80, 10, 1, "PA"),
    ]
    first_tick = [w for w in Windower(10, 1).process(flows) if w.window_end == 1.0]
    counts = {w.src: w.conn_count for w in first_tick}
    assert counts == {"A": 1, "B": 2}


def test_matches_brute_force_on_s0():
    cfg = load_config()
    flows = list(Simulator(cfg, load_scenario(ROOT / "scenarios" / "S0.yaml"), seed=1))
    out = list(Windower(cfg.windows.rate_window_s, cfg.windows.tick_s).process(flows))
    assert len(out) > 100
    for rec in out[::25]:
        expected = sum(
            1 for f in flows if f.src == rec.src and rec.window_start <= f.ts < rec.window_end
        )
        assert rec.conn_count == expected


def test_detection_code_never_reads_labels():
    for path in (ROOT / "detection").glob("*.py"):
        text = path.read_text()
        assert "is_legit" not in text, path
        assert ".label" not in text, path