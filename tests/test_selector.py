import pathlib

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from core.schemas import ActionType, Incident, RiskInputs, RiskResult, Severity
from defence.selector import ActionOption, SelectorConfig, select
from impact.engine import ImpactResult

A = ActionType
CFG = SelectorConfig.model_validate(
    yaml.safe_load((pathlib.Path(__file__).resolve().parents[1] / "config/defaults.yaml").read_text())["selector"]
)
ALL = set(A)


def incident(score=81.1, sev=Severity.CRITICAL):
    r = RiskResult(inputs=RiskInputs(likelihood=1, confidence=1, asset=1, impact=1), score=score, severity=sev)
    return Incident(id="inc-t", device_id="dev-x", anomaly_id="an-t", layer="L4", created_ts=0.0, risk=r)


def opt(action, d, avail=99.0, services=(), alt=False):
    imp = ImpactResult(action=action, target="dev-x", affected_nodes=[], affected_services=list(services),
                       disruption=d, alt_path_available=alt)
    return ActionOption(impact=imp, predicted_availability=avail)


def opts(dm=0.0, dr=10.0, di=80.0, **avail):
    return {A.MONITOR: opt(A.MONITOR, dm, avail.get("m", 99.0)),
            A.RESTRICT: opt(A.RESTRICT, dr, avail.get("r", 99.0), ["web-frontend"]),
            A.ISOLATE: opt(A.ISOLATE, di, avail.get("i", 96.0), ["web-frontend", "auth"])}


def test_worked_example_restrict_wins():
    d = select(incident(), opts(), ALL, CFG)
    assert d.chosen is A.RESTRICT and d.alternative is A.ISOLATE and not d.manual_review
    res = {c.action: c.residual_risk for c in d.candidates}
    assert res[A.MONITOR] == pytest.approx(64.88)
    assert res[A.RESTRICT] == pytest.approx(20.275)
    assert res[A.ISOLATE] == pytest.approx(4.055)
    assert "ISOLATE not chosen: higher disruption" in d.explanation


def test_low_severity_chooses_monitor():
    d = select(incident(20.0, Severity.LOW), opts(), ALL, CFG)
    assert d.chosen is A.MONITOR


def test_empty_feasible_set_proposes_strongest_and_flags_review():
    # only Monitor allowed: its residual (64.88) misses the target, so it is proposed with manual review
    d = select(incident(), opts(), {A.MONITOR}, CFG)
    assert d.chosen is A.MONITOR and d.manual_review
    assert "manual review" in d.explanation


def test_availability_floor_drops_action():
    # restrict and isolate both below the floor: only Monitor survives, infeasible -> manual review
    d = select(incident(), opts(i=90.0, r=90.0), ALL, CFG)
    assert d.chosen is A.MONITOR and d.manual_review
    assert "predicted availability" in next(c for c in d.candidates if c.action is A.RESTRICT).rejected_reason
    # only restrict below the floor: isolate is the one feasible action
    d = select(incident(), opts(i=96.0, r=90.0), ALL, CFG)
    assert d.chosen is A.ISOLATE and not d.manual_review


def test_critical_service_needs_authorisation():
    # web-frontend is touched by both restrict and isolate: blocked unless authorised
    d = select(incident(), opts(), ALL, CFG, critical_services={"web-frontend"})
    assert d.chosen is A.MONITOR and d.manual_review
    d = select(incident(), opts(), ALL, CFG, critical_services={"web-frontend"}, authorised_services={"web-frontend"})
    assert d.chosen is A.RESTRICT


def test_validator_rejection():
    v = lambda a: "conflicting rule" if a is A.RESTRICT else None
    d = select(incident(), opts(), ALL, CFG, validator=v)
    assert d.chosen is A.ISOLATE
    assert "conflicting rule" in next(c for c in d.candidates if c.action is A.RESTRICT).rejected_reason


def test_tie_break_prefers_higher_security_per_disruption():
    d = select(incident(), opts(dr=50.0, di=50.0), ALL, CFG)
    assert d.chosen is A.ISOLATE  # equal D, isolate has the higher rr


def test_no_allowed_actions():
    d = select(incident(), opts(), set(), CFG)
    assert d.chosen is None and d.alternative is None and d.manual_review


@given(st.sets(st.sampled_from(list(A))), st.floats(0, 100), st.floats(0, 100), st.floats(0, 100),
       st.floats(0, 100))
def test_selector_never_leaves_layer_filter(allowed, dm, dr, di, score):
    sev = Severity.LOW if score <= 25 else Severity.CRITICAL
    d = select(incident(score, sev), opts(dm, dr, di), allowed, CFG)
    assert d.chosen is None or d.chosen in allowed
    assert d.alternative is None or d.alternative in allowed