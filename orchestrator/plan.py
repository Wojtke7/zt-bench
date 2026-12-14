"""Randomized complete blocks: every round has every cell once, in a seeded order."""

from __future__ import annotations

import random
from dataclasses import dataclass

from .params import CONFIGS


@dataclass(frozen=True)
class Cell:
    n: int
    config: str

    @property
    def mtls(self) -> str:
        return CONFIGS[self.config][0]

    @property
    def jwt(self) -> str:
        return CONFIGS[self.config][1]

    @property
    def label(self) -> str:
        return f"N{self.n}-{self.config}"


def shuffled(items: list, rng: random.Random) -> list:
    # Fisher-Yates on rng.random(): random.shuffle is not stable across
    # Python versions for the same seed.
    out = list(items)
    for i in range(len(out) - 1, 0, -1):
        j = int(rng.random() * (i + 1))
        out[i], out[j] = out[j], out[i]
    return out


def make_plan(
    chain_lengths: list[int], configs: list[str], rounds: int, seed: int
) -> list[list[Cell]]:
    rng = random.Random(seed)
    cells = [Cell(n, c) for n in sorted(chain_lengths) for c in configs]
    return [shuffled(cells, rng) for _ in range(rounds)]
