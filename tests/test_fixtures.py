import json
import pathlib

import pytest

from core.schemas import ActionType, Decision, Incident, Outcome, Rule

FIX = pathlib.Path(__file__).parent / "fixtures"


def load(name, model):
    return model.model_validate(json.loads((FIX / name).read_text()))


@pytest.mark.parametrize(
    "name,model",
    [("incident.json", Incident), ("decision.json", Decision),
     ("rule.json", Rule), ("outcome.json", Outcome)],
)
def test_fixture_validates(name, model):
    load(name, model)


def test_decision_matches_worked_example():
    d = load("decision.json", Decision)
    r = load("incident.json", Incident).risk.score
    for c in d.candidates:
        assert c.residual_risk == pytest.approx(r * (1 - c.rr))
    assert d.chosen is ActionType.RESTRICT
    feasible = [c for c in d.candidates if c.feasible]
    assert min(feasible, key=lambda c: c.disruption).action is d.chosen