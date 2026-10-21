"""Find all timestamp seeds in a bounded window; simulate delays without sleeping."""

from dataclasses import dataclass

from Python.entropy import Entropy, FixtureEntropy, SecureEntropy
from Python.Set3.Solution3_21 import MASK, MT19937


@dataclass
class SimulatedClock:
    now: int

    def __post_init__(self) -> None:
        if not 0 <= self.now <= MASK:
            raise ValueError("Use unsigned 32-bit Unix seconds")

    def advance(self, seconds: int) -> None:
        if seconds < 0 or self.now + seconds > MASK:
            raise ValueError("Clock must stay within unsigned 32-bit Unix seconds")
        self.now += seconds


class TimestampOracle:
    def __init__(self, clock: SimulatedClock, *, entropy: Entropy | None = None):
        self._clock, self._entropy = clock, entropy or SecureEntropy()

    def issue(self) -> int:
        self._clock.advance(40 + self._entropy.below(961))
        generator = MT19937(self._clock.now)
        self._clock.advance(40 + self._entropy.below(961))
        return generator.next_uint32()


def recent_seeds(output: int, now: int, *, window: int = 2000) -> tuple[int, ...]:
    if not 0 <= output <= MASK or not 0 <= now <= MASK or window < 0:
        raise ValueError("Use 32-bit words and a nonnegative search window")
    return tuple(
        seed
        for seed in range(now, max(0, now - window) - 1, -1)
        if MT19937(seed).next_uint32() == output
    )


def solve() -> tuple[int, ...]:
    clock = SimulatedClock(1_700_000_000)
    service = TimestampOracle(clock, entropy=FixtureEntropy(b"Timestamp seed"))
    output = service.issue()
    return recent_seeds(output, clock.now)


def challenge22() -> bool:
    clock = SimulatedClock(1_700_000_000)
    entropy = FixtureEntropy(b"Timestamp seed")
    expected = clock.now + 40 + entropy.below(961)
    service = TimestampOracle(clock, entropy=FixtureEntropy(b"Timestamp seed"))
    return recent_seeds(service.issue(), clock.now) == (expected,)


def main() -> None:
    print("Timestamp seed candidates: " + " ".join(map(str, solve())))


if __name__ == "__main__":
    main()
