"""MT19937: 2002 single-word initialization and the complete 624-word recurrence."""

from collections.abc import Iterable

MASK = 2**32 - 1
N, M = 624, 397
REFERENCE_SEED = 5489
REFERENCE_FIRST = (
    3499211612,
    581869302,
    3890346734,
    3586334585,
    545404204,
    4161255391,
    3922919429,
    949333985,
    2715962298,
    1323567403,
)


def temper(word: int) -> int:
    if not 0 <= word <= MASK:
        raise ValueError("Use a 32-bit unsigned word")
    word ^= word >> 11
    word ^= (word << 7) & 0x9D2C5680
    word ^= (word << 15) & 0xEFC60000
    return (word ^ (word >> 18)) & MASK


class MT19937:
    """Advance the in-place twist one word per draw; output matches mt19937ar."""

    def __init__(self, seed: int):
        if not 0 <= seed <= MASK:
            raise ValueError("Use a 32-bit unsigned seed")
        self._state = [seed]
        for index in range(1, N):
            previous = self._state[-1]
            self._state.append(
                (1812433253 * (previous ^ (previous >> 30)) + index) & MASK
            )
        self._index = 0

    @classmethod
    def from_state(cls, state: Iterable[int]) -> "MT19937":
        words = list(state)
        if len(words) != N or any(not 0 <= word <= MASK for word in words):
            raise ValueError("Supply exactly 624 unsigned 32-bit state words")
        result = cls.__new__(cls)
        result._state, result._index = words.copy(), 0
        return result

    def next_uint32(self) -> int:
        index = self._index
        combined = (self._state[index] & 0x80000000) | (
            self._state[(index + 1) % N] & 0x7FFFFFFF
        )
        word = self._state[(index + M) % N] ^ (combined >> 1)
        if combined & 1:
            word ^= 0x9908B0DF
        self._state[index] = word
        self._index = (index + 1) % N
        return temper(word)

    def bytes(self, count: int) -> bytes:
        """Little-endian words, truncated at the end; each call consumes whole words."""
        if count < 0:
            raise ValueError("Count must be nonnegative")
        return b"".join(
            self.next_uint32().to_bytes(4, "little") for _ in range((count + 3) // 4)
        )[:count]

    def bytes_manual(self, count: int) -> bytes:
        """Serialize each generated word with explicit little-endian shifts."""
        if count < 0:
            raise ValueError("Count must be nonnegative")
        output = bytearray()
        for _ in range((count + 3) // 4):
            word = self.next_uint32()
            for digit in range(4):
                output.append((word >> (8 * digit)) & 0xFF)
        return bytes(output[:count])


def solve() -> tuple[int, ...]:
    generator = MT19937(REFERENCE_SEED)
    return tuple(generator.next_uint32() for _ in REFERENCE_FIRST)


def challenge21() -> bool:
    reference = MT19937(REFERENCE_SEED).bytes(4 * len(REFERENCE_FIRST))
    manual = MT19937(REFERENCE_SEED).bytes_manual(4 * len(REFERENCE_FIRST))
    return solve() == REFERENCE_FIRST and reference == manual


def main() -> None:
    print(" ".join(map(str, solve())))


if __name__ == "__main__":
    main()
