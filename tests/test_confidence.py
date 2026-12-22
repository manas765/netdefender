import pytest

from core.config import load_config
from detection.confidence import confidence

CFG = load_config().detectors.confidence


def test_ladder():
    assert confidence(1, False, CFG) == 60
    assert confidence(2, False, CFG) == 80
    assert confidence(3, False, CFG) == 95
    assert confidence(9, False, CFG) == 95


def test_benign_burst_subtracts_15():
    assert confidence(3, True, CFG) == 80
    assert confidence(1, True, CFG) == 45


def test_zero_windows_is_an_error():
    with pytest.raises(ValueError):
        confidence(0, False, CFG)