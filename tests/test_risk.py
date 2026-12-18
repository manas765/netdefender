import pathlib

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from core.schemas import RiskConfig, RiskInputs, Severity
from risk.engine import compute_risk, impact_score, severity_for

CFG_PATH = pathlib.Path(__file__).resolve().parents[1] / "config" / "defaults.yaml"


@pytest.fixture(scope="module")
def cfg() -> RiskConfig:
    return RiskConfig.model_validate(yaml.safe_load(CFG_PATH.read_text())["risk"])


def test_pinned_example(cfg):
    r = compute_risk(RiskInputs(likelihood=82, confidence=91, asset=60, impact=90), cfg)
    assert r.score == pytest.approx(81.1)
    assert r.severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "score,expected",
    [(0, "LOW"), (25, "LOW"), (25.0001, "MEDIUM"), (50, "MEDIUM"), (50.01, "HIGH"),
     (75, "HIGH"), (75.0001, "CRITICAL"), (100, "CRITICAL")],
)
def test_band_edges_use_unrounded_score(cfg, score, expected):
    assert severity_for(score, cfg).value == expected


def test_impact_table(cfg):
    assert impact_score(0, cfg) == 25
    assert impact_score(2, cfg) == 25
    assert impact_score(3, cfg) == 60
    assert impact_score(5, cfg) == 60
    assert impact_score(6, cfg) == 90
    assert impact_score(10_000, cfg) == 90


def test_weights_must_sum_to_one():
    bad = yaml.safe_load(CFG_PATH.read_text())["risk"]
    bad["weights"]["impact"] = 0.2
    with pytest.raises(ValidationError):
        RiskConfig.model_validate(bad)


def test_impact_table_must_end_open():
    bad = yaml.safe_load(CFG_PATH.read_text())["risk"]
    bad["impact_table"][-1]["max_dependents"] = 99
    with pytest.raises(ValidationError):
        RiskConfig.model_validate(bad)


pct = st.floats(min_value=0, max_value=100, allow_nan=False)


@given(pct, pct, pct, pct)
def test_risk_in_range(l, c, a, i):
    cfg = RiskConfig.model_validate(yaml.safe_load(CFG_PATH.read_text())["risk"])
    r = compute_risk(RiskInputs(likelihood=l, confidence=c, asset=a, impact=i), cfg)
    assert 0 <= r.score <= 100


@given(pct, pct, pct, pct, st.floats(min_value=0, max_value=100, allow_nan=False),
       st.sampled_from(["likelihood", "confidence", "asset", "impact"]))
def test_risk_monotone_in_each_input(l, c, a, i, bump, field):
    cfg = RiskConfig.model_validate(yaml.safe_load(CFG_PATH.read_text())["risk"])
    base = {"likelihood": l, "confidence": c, "asset": a, "impact": i}
    hi = {**base, field: max(base[field], bump)}
    assert compute_risk(RiskInputs(**hi), cfg).score >= compute_risk(RiskInputs(**base), cfg).score - 1e-9
