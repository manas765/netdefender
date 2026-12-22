import pytest
from pydantic import ValidationError

from core.config import Config, load_config


def test_loads_defaults():
    cfg = load_config()
    assert cfg.windows.rate_window_s == 60
    assert cfg.risk.weights.likelihood == 0.40


def test_hash_is_stable():
    assert load_config().sha256() == load_config().sha256()


def test_bad_value_fails():
    data = load_config().model_dump(mode="json")
    data["windows"]["tick_s"] = 0
    with pytest.raises(ValidationError):
        Config(**data)