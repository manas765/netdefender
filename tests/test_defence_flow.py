import json
import pathlib

import pytest
import yaml

from core.schemas import ActionType, Decision, DecisionState, Rule
from defence.enforcement import EnforcementError, SimulatedEnforcement
from defence.lifecycle import TRANSITIONS, DecisionLifecycle, IllegalTransition
from defence.safe_mode import SafeMode, SafeModeConfig
from defence.validator import RuleValidator

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIX = ROOT / "tests/fixtures"
S, A = DecisionState, ActionType


def rule(**kw):
    base = json.loads((FIX / "rule.json").read_text())
    base.update(kw)
    return Rule.model_validate(base)


def decision():
    return Decision.model_validate(json.loads((FIX / "decision.json").read_text()))


class FakeSink:
    def __init__(self, fail=False):
        self.rules, self.fail = {}, fail

    def apply_rule(self, r):
        if self.fail:
            raise RuntimeError("boom")
        self.rules[r.id] = r

    def remove_rule(self, rid):
        del self.rules[rid]


def make(protected=("web-01",), fail=False, max_fail=3):
    safe = SafeMode(SafeModeConfig(max_consecutive_failures=max_fail))
    sink = FakeSink(fail)
    return SimulatedEnforcement(sink, RuleValidator(protected), safe), sink, safe


# --- validator ---------------------------------------------------------------------------------

def test_validator_accepts_good_rule():
    assert RuleValidator(["web-01"]).validate(rule(), [], {"inc-001"}) == []


def test_validator_rejections():
    v = RuleValidator(["web-01"])
    assert "not derived from an approved incident" in v.validate(rule(), [], set())
    assert "target is a protected node" in v.validate(rule(target_device="web-01"), [], {"inc-001"})
    other = rule(id="rule-000")
    assert any("conflicts" in r for r in v.validate(rule(), [other], {"inc-001"}))
    assert "restrict rule needs a limit or a match" in v.validate(
        rule(rate_limit_pps=None), [], {"inc-001"})
    assert "isolate rule takes no parameters" in v.validate(rule(action="ISOLATE"), [], {"inc-001"})


def test_monitor_is_never_blocked_by_protection():
    assert RuleValidator(["web-01"]).check_action(A.MONITOR, "web-01", []) is None


# --- state machine -----------------------------------------------------------------------------

def test_happy_path_to_success():
    lc = DecisionLifecycle(decision())
    lc.simulate("op")
    lc.approve("op", "k1")
    for to in (S.APPLIED, S.VERIFYING, S.SUCCESS):
        lc.transition(to, "system")
    assert lc.state is S.SUCCESS and lc.decision.state is S.SUCCESS
    assert [e.to_state for e in lc.history][:2] == [S.SIMULATED, S.APPROVED]


@pytest.mark.parametrize("src", list(S))
@pytest.mark.parametrize("dst", list(S))
def test_only_table_transitions_are_legal(src, dst):
    lc = DecisionLifecycle(decision())
    lc.state = src
    if dst in TRANSITIONS[src]:
        assert lc.transition(dst, "t").to_state is dst
    else:
        with pytest.raises(IllegalTransition):
            lc.transition(dst, "t")


def test_cannot_approve_without_simulating():
    with pytest.raises(IllegalTransition):
        DecisionLifecycle(decision()).approve("op", "k")


def test_auto_approve_is_opt_in():
    lc = DecisionLifecycle(decision(), auto_approve=True)
    lc.approve("experiment", "k")
    assert lc.state is S.APPROVED


def test_approve_is_idempotent():
    lc = DecisionLifecycle(decision())
    lc.simulate("op")
    first = lc.approve("op", "same-key")
    again = lc.approve("op", "same-key")
    assert first is again and len(lc.history) == 2


def test_key_cannot_be_reused_for_another_action():
    lc = DecisionLifecycle(decision())
    lc.simulate("op")
    lc.approve("op", "k")
    with pytest.raises(IllegalTransition):
        lc.transition(S.APPLIED, "op", "k")


# --- enforcement + safe mode -------------------------------------------------------------------

def test_apply_and_rollback():
    enf, sink, _ = make()
    rec = enf.apply(rule(), {"inc-001"})
    assert "rule-001" in sink.rules and rec.prior_rule_ids == ()
    enf.rollback("rule-001")
    assert sink.rules == {} and enf.active_rules == []


def test_rollback_only_for_applied_rules():
    enf, _, _ = make()
    with pytest.raises(EnforcementError):
        enf.rollback("never-applied")


def test_unapproved_incident_rejected_and_nothing_applied():
    enf, sink, _ = make()
    with pytest.raises(EnforcementError):
        enf.apply(rule(), set())
    assert sink.rules == {}


def test_repeated_failures_trip_safe_mode_then_only_monitor():
    enf, _, safe = make(max_fail=2)
    for _ in range(2):
        with pytest.raises(EnforcementError):
            enf.apply(rule(), set())
    assert safe.active and safe.reason
    with pytest.raises(EnforcementError, match="safe mode"):
        enf.apply(rule(), {"inc-001"})
    assert safe.filter_allowed(set(A)) == {A.MONITOR}
    safe.reset()
    assert safe.filter_allowed(set(A)) == set(A)


def test_success_resets_failure_count():
    enf, _, safe = make(max_fail=2)
    with pytest.raises(EnforcementError):
        enf.apply(rule(), set())
    enf.apply(rule(), {"inc-001"})
    with pytest.raises(EnforcementError):
        enf.apply(rule(id="rule-002", target_device="dev-lab-02"), set())
    assert not safe.active


def test_backend_error_trips_safe_mode_immediately():
    enf, _, safe = make(fail=True)
    with pytest.raises(EnforcementError):
        enf.apply(rule(), {"inc-001"})
    assert safe.active and "invariant error" in safe.reason


def test_two_isolating_rules_on_one_target_conflict():
    enf, _, _ = make()
    enf.apply(rule(), {"inc-001"})
    with pytest.raises(EnforcementError, match="conflicts"):
        enf.apply(rule(id="rule-002", action="ISOLATE", rate_limit_pps=None), {"inc-001"})


# --- the whole stage together ------------------------------------------------------------------

def test_recommended_to_applied_with_fixtures():
    enf, sink, _ = make()
    lc = DecisionLifecycle(decision())
    lc.simulate("operator")
    lc.approve("operator", "approve-1")
    enf.apply(rule(), {"inc-001"})  # incident is approved now
    lc.transition(S.APPLIED, "system")
    assert lc.state is S.APPLIED and "rule-001" in sink.rules


def test_defaults_yaml_sections_load():
    cfg = yaml.safe_load((ROOT / "config/defaults.yaml").read_text())
    assert cfg["approval"]["auto_approve"] is False
    SafeModeConfig.model_validate(cfg["safe_mode"])