"""Labelled QuickCart windows with random attack mixes, shared by training and evaluation."""

from __future__ import annotations

import random

from . import config
from .simulator import QuickCartSimulator

# (attack set, weight). "D1" = lateral chain, stage 1 only (the pivot has not acted yet).
MIX = [((), 15), (("A",), 12), (("B",), 8), (("C",), 12), (("D1",), 20), (("D",), 18),
       (("A", "D1"), 5), (("B", "C"), 5), (("A", "B", "C"), 5)]


def attack_windows(n: int, seed: int, mix=MIX, n_users: int = config.N_USERS):
    """Yield (attack names, records, truth) for n windows."""
    sim = QuickCartSimulator(n_users=n_users, seed=seed)
    rnd = random.Random(seed)
    combos, weights = zip(*mix)
    for _ in range(n):
        combo = rnd.choices(combos, weights)[0]
        attacks = tuple("D" if a == "D1" else a for a in combo)
        kwargs = {
            "A": {"volume": rnd.choice([rnd.randint(10, 40), rnd.randint(40, 400)])},
            "B": {"calls": rnd.randint(1, 5), "probes": rnd.randint(0, 3)},
            "C": {"calls": rnd.randint(1, 30)},
            "D": {"stage": 1 if "D1" in combo else 2},
        }
        records = sim.window(sim.random_start(), config.WINDOW_MINUTES, attacks=attacks, attack_kwargs=kwargs)
        yield combo, records, {k: (set(v) if isinstance(v, set) else list(v)) for k, v in sim.truth.items()}
