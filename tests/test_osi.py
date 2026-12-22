import pytest
from pydantic import ValidationError

from core.schemas import ActionType
from detection.osi import OsiEntry, load_osi


def test_fixed_rate_row():
    e = load_osi().get("fixed_rate")
    assert e.primary == "L4"
    assert e.related == ["L3"]
    assert ActionType.RESTRICT in e.allowed_actions


def test_all_three_detectors_present():
    assert {"fixed_rate", "ewma_rate", "port_scan"} <= set(load_osi().names())


def test_bad_layer_fails():
    with pytest.raises(ValidationError):
        OsiEntry(primary="L9", related=[], allowed_actions=["MONITOR"])


def test_unknown_detector_raises():
    with pytest.raises(KeyError):
        load_osi().get("does_not_exist")