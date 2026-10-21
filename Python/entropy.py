"""Secure production randomness and reproducible, explicitly test-only entropy."""

import hashlib
import secrets
from collections.abc import Callable
from typing import Protocol

from Python.reliability import UNIFORM_REJECTION_ATTEMPTS


class Entropy(Protocol):
    def bytes(self, count: int) -> bytes: ...
    def below(self, bound: int) -> int: ...


class SecureEntropy:
    def bytes(self, count: int) -> bytes:
        return secrets.token_bytes(count)

    def below(self, bound: int) -> int:
        return _below_32(bound, self.bytes)


class WideEntropy192:
    """One fixed 192-bit draw per bounded choice for auditable IID calls.

    Rejection is explicit. Conditional on acceptance, reduction modulo the
    bound is exactly uniform; every call consumes precisely 24 fresh bytes.
    """

    def __init__(self, source: Entropy | None = None, *, manual: bool = False):
        self._source = source or SecureEntropy()
        self._manual = manual

    def bytes(self, count: int) -> bytes:
        return self._source.bytes(count)

    def below(self, bound: int) -> int:
        if not 1 <= bound <= 2**31 - 1:
            raise ValueError("Bound must be in 1..2^31-1")
        block = self._source.bytes(24)
        if len(block) != 24:
            raise ValueError("Entropy source must return exactly 24 bytes")
        if self._manual:
            word = 0
            for byte in block:
                word = (word << 8) | byte
        else:
            word = int.from_bytes(block, "big")
        limit = 2**192 - 2**192 % bound
        if word >= limit:
            raise RuntimeError("Wide uniform sampling exhausted its reliability budget")
        return word % bound


def _below_32(bound: int, draw: Callable[[int], bytes]) -> int:
    """Uniform integer sampling with an explicit 2^-256 exhaustion bound."""
    if not 1 <= bound <= 2**31 - 1:
        raise ValueError("Bound must be in 1..2^31-1")
    limit = 2**32 - 2**32 % bound
    for _ in range(UNIFORM_REJECTION_ATTEMPTS):
        value = int.from_bytes(draw(4), "big")
        if value < limit:
            return value % bound
    raise RuntimeError("Uniform rejection sampling exceeded its reliability budget")


class FixtureEntropy:
    """SHA-256 counter stream for fixtures. Never use this to generate real keys."""

    def __init__(
        self,
        seed: bytes = b"Set 2",
        *,
        mode: int | None = None,
        digest: Callable[[bytes], bytes] | None = None,
    ):
        if mode not in (None, 0, 1):
            raise ValueError("Fixture mode must be 0 (ECB) or 1 (CBC)")
        self._seed, self._mode = seed, mode
        self._digest = digest or (lambda data: hashlib.sha256(data).digest())
        self._counter = 0
        self._buffer = b""

    @property
    def generated_blocks(self) -> int:
        """Number of SHA-256 counter blocks produced for this fixture."""
        return self._counter

    @property
    def buffered_bytes(self) -> int:
        """Unconsumed bytes in the current counter block."""
        return len(self._buffer)

    def bytes(self, count: int) -> bytes:
        if count < 0:
            raise ValueError("Count must be nonnegative")
        while len(self._buffer) < count:
            block = self._digest(
                b"Cryptopals fixture\0" + self._seed + self._counter.to_bytes(8, "big")
            )
            if len(block) != 32:
                raise ValueError("Fixture SHA-256 digest must contain 32 bytes")
            self._buffer += block
            self._counter += 1
        answer, self._buffer = self._buffer[:count], self._buffer[count:]
        return answer

    def below(self, bound: int) -> int:
        if bound == 2 and self._mode is not None:
            return self._mode
        return _below_32(bound, self.bytes)
