"""ABE 测试夹具。

测试随机源使用 Python 的 Mersenne Twister 仅用于可重复性，生产代码不得采用；
生产随机标量由 ``campus_file_verify.abe.pairing`` 默认调用 ``secrets``。
"""

from __future__ import annotations

import random

import pytest


class DeterministicRandom:
    """可重复的测试随机源，签名为 ``rng(bound) -> [0, bound)``。"""

    def __init__(self, seed: int) -> None:
        self._generator = random.Random(seed)
        self.calls = 0

    def __call__(self, bound: int) -> int:
        self.calls += 1
        return self._generator.randrange(bound)


@pytest.fixture
def rng_factory():
    """返回构造 DeterministicRandom 的工厂。"""

    def make(seed: int = 20261217) -> DeterministicRandom:
        return DeterministicRandom(seed)

    return make
