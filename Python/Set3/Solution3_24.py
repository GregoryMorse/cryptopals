"""Break a 16-bit MT stream seed and recognize timestamp-seeded reset tokens."""

import time
from collections.abc import Callable

from Python.entropy import Entropy, FixtureEntropy, SecureEntropy
from Python.Set3.Solution3_21 import MASK, MT19937

KNOWN_SUFFIX = b"A" * 14


def mt_stream(data: bytes, seed: int) -> bytes:
    if not 0 <= seed < 2**16:
        raise ValueError("The challenge stream cipher has a 16-bit seed")
    stream = MT19937(seed).bytes(len(data))
    return bytes(a ^ b for a, b in zip(data, stream, strict=True))


def mt_stream_manual(data: bytes, seed: int) -> bytes:
    """The proof route: handwritten MT, explicit word bytes and bytewise XOR."""
    if not 0 <= seed < 2**16:
        raise ValueError("The challenge stream cipher has a 16-bit seed")
    stream = MT19937(seed).bytes_manual(len(data))
    result = bytearray(len(data))
    for index in range(len(data)):
        result[index] = data[index] ^ stream[index]
    return bytes(result)


class MTStreamService:
    def __init__(self, *, seed: int | None = None, entropy: Entropy | None = None):
        self._entropy = entropy or SecureEntropy()
        self._seed = self._entropy.below(2**16) if seed is None else seed
        if not 0 <= self._seed < 2**16:
            raise ValueError("Use a 16-bit seed")

    def encrypt(self, data: bytes) -> bytes:
        prefix = self._entropy.bytes(self._entropy.below(256))
        return mt_stream(prefix + data, self._seed)


def recover_seed(
    ciphertext: bytes,
    known_suffix: bytes = KNOWN_SUFFIX,
    *,
    first: int = 0,
    last: int = 2**16 - 1,
) -> int | None:
    if (
        not known_suffix
        or len(known_suffix) > len(ciphertext)
        or not 0 <= first <= last < 2**16
    ):
        raise ValueError(
            "Supply a nonempty suffix and valid inclusive 16-bit seed bounds"
        )
    offset = len(ciphertext) - len(known_suffix)
    expected = bytes(
        a ^ b for a, b in zip(ciphertext[offset:], known_suffix, strict=True)
    )
    for seed in range(first, last + 1):
        if MT19937(seed).bytes(len(ciphertext))[offset:] == expected:
            return seed
    return None


def recover_seeds_manual(
    ciphertext: bytes,
    known_suffix: bytes = KNOWN_SUFFIX,
    *,
    first: int = 0,
    last: int = 2**16 - 1,
) -> tuple[int, ...]:
    """Return every verified candidate; the observation need not identify one seed."""
    if (
        not known_suffix
        or len(known_suffix) > len(ciphertext)
        or not 0 <= first <= last < 2**16
    ):
        raise ValueError(
            "Supply a nonempty suffix and valid inclusive 16-bit seed bounds"
        )
    offset = len(ciphertext) - len(known_suffix)
    matches = []
    for seed in range(first, last + 1):
        candidate = mt_stream_manual(ciphertext, seed)
        if candidate[offset:] == known_suffix:
            matches.append(seed)
    return tuple(matches)


def reset_token(timestamp: int, *, length: int = 16) -> bytes:
    if not 0 <= timestamp <= MASK or length < 8:
        raise ValueError("Use a 32-bit timestamp and at least eight token bytes")
    return MT19937(timestamp).bytes(length)


def reset_token_manual(timestamp: int, *, length: int = 16) -> bytes:
    if not 0 <= timestamp <= MASK or length < 8:
        raise ValueError("Use a 32-bit timestamp and at least eight token bytes")
    return MT19937(timestamp).bytes_manual(length)


class ResetTokenService:
    """A deliberately weak password-reset issuer; the attacker sees only a token."""

    def __init__(self, clock: Callable[[], int] | None = None, *, length: int = 16):
        if length < 8:
            raise ValueError("Use at least eight token bytes")
        self._clock = clock or (lambda: int(time.time()))
        self._length = length

    def issue(self) -> bytes:
        return reset_token(self._clock(), length=self._length)


def token_seeds(token: bytes, now: int, *, window: int = 2000) -> tuple[int, ...]:
    if len(token) < 8 or not 0 <= now <= MASK or window < 0:
        raise ValueError(
            "Supply at least eight token bytes and a bounded recent window"
        )
    return tuple(
        timestamp
        for timestamp in range(now, max(0, now - window) - 1, -1)
        if reset_token(timestamp, length=len(token)) == token
    )


def token_seeds_manual(
    token: bytes, now: int, *, window: int = 2000
) -> tuple[int, ...]:
    if len(token) < 8 or not 0 <= now <= MASK or window < 0:
        raise ValueError(
            "Supply at least eight token bytes and a bounded recent window"
        )
    matches = []
    for timestamp in range(now, max(0, now - window) - 1, -1):
        if reset_token_manual(timestamp, length=len(token)) == token:
            matches.append(timestamp)
    return tuple(matches)


def solve() -> tuple[int, tuple[int, ...]]:
    # A deterministic weak-key fixture keeps the educational example quick.
    service = MTStreamService(seed=1337, entropy=FixtureEntropy(b"MT stream"))
    recovered = recover_seed(service.encrypt(KNOWN_SUFFIX))
    if recovered is None:
        raise ValueError("Weak MT seed was not found")
    timestamp = 1_700_000_000
    issuer = ResetTokenService(lambda: timestamp)
    return recovered, token_seeds(issuer.issue(), timestamp + 137)


def challenge24() -> bool:
    service = MTStreamService(seed=1337, entropy=FixtureEntropy(b"MT stream"))
    ciphertext = service.encrypt(KNOWN_SUFFIX)
    token = reset_token(1_700_000_000)
    return (
        solve() == (1337, (1_700_000_000,))
        and recover_seeds_manual(ciphertext) == (1337,)
        and token == reset_token_manual(1_700_000_000)
        and token_seeds_manual(token, 1_700_000_137) == (1_700_000_000,)
    )


def main() -> None:
    seed, tokens = solve()
    print(f"16-bit seed: {seed}")
    print("Reset-token timestamp candidates: " + " ".join(map(str, tokens)))


if __name__ == "__main__":
    main()
