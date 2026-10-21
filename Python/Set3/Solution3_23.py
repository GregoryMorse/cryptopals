"""Untemper 624 consecutive outputs and predict the generator's future."""

from collections.abc import Iterable

from Python.Set3.Solution3_21 import MASK, MT19937, N


def undo_right(value: int, shift: int) -> int:
    if not 0 <= value <= MASK or not 1 <= shift <= 31:
        raise ValueError("Use a 32-bit word and a shift between 1 and 31")
    answer = value
    for _ in range((32 + shift - 1) // shift):
        answer = value ^ (answer >> shift)
    return answer


def undo_left(value: int, shift: int, mask: int) -> int:
    if not 0 <= value <= MASK or not 0 <= mask <= MASK or not 1 <= shift <= 31:
        raise ValueError("Use 32-bit words and a shift between 1 and 31")
    answer = value
    for _ in range((32 + shift - 1) // shift):
        answer = value ^ ((answer << shift) & mask)
    return answer


def untemper(value: int) -> int:
    value = undo_right(value, 18)
    value = undo_left(value, 15, 0xEFC60000)
    value = undo_left(value, 7, 0x9D2C5680)
    return undo_right(value, 11)


def clone(outputs: Iterable[int]) -> MT19937:
    observed = tuple(outputs)
    if len(observed) != N:
        raise ValueError("Observe exactly 624 consecutive full 32-bit outputs")
    return MT19937.from_state(map(untemper, observed))


def clone_manual(outputs: Iterable[int]) -> MT19937:
    observed = tuple(outputs)
    if len(observed) != N:
        raise ValueError("Observe exactly 624 consecutive full 32-bit outputs")
    state = [0] * N
    for index in range(N):
        state[index] = untemper(observed[index])
    return MT19937.from_state(state)


def solve() -> tuple[int, ...]:
    original = MT19937(0x12345678)
    observations = [original.next_uint32() for _ in range(N)]
    copied = clone(observations)
    predicted = tuple(copied.next_uint32() for _ in range(10))
    if predicted != tuple(original.next_uint32() for _ in range(10)):
        raise ValueError("Clone failed to predict the source's continuation")
    return predicted


def challenge23() -> bool:
    original = MT19937(0x12345678)
    observed = [original.next_uint32() for _ in range(N)]
    copied, manual = clone(observed), clone_manual(observed)
    return all(
        copied.next_uint32() == manual.next_uint32() == original.next_uint32()
        for _ in range(3 * N)
    )


def main() -> None:
    print("Predicted next outputs: " + " ".join(map(str, solve())))


if __name__ == "__main__":
    main()
