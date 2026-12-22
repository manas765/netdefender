"""One master seed -> one independent random generator per named component."""
from __future__ import annotations

import hashlib

import numpy as np


class SeedManager:
    def __init__(self, master_seed: int) -> None:
        self._master = master_seed

    def rng(self, name: str) -> np.random.Generator:
        """Same master seed + same name always gives the same generator.
        Different names give independent generators, so adding a component
        never changes the numbers another component sees."""
        digest = hashlib.sha256(name.encode()).digest()
        key = int.from_bytes(digest, "big")
        return np.random.default_rng(np.random.SeedSequence([self._master, key]))