"""Manual historical table selection and five-bit scalar window arithmetic.

The default route scans all sixteen rows with four independent 32-bit
lanes. Direct indexing and whole-integer shifts remain reference routes.
"""

from collections.abc import Sequence
from dataclasses import dataclass

WORD_BITS = 64
RADIX = 1 << WORD_BITS
WORD_MASK = RADIX - 1
LANE_MASK = (1 << 32) - 1
VECTOR_MASK = (1 << 128) - 1


def _words(values: Sequence[int], count: int) -> None:
    if len(values) != count or any(not 0 <= value < RADIX for value in values):
        raise ValueError(f"expected exactly {count} unsigned 64-bit words")


def _broadcast(value: int) -> int:
    low = value & LANE_MASK
    return sum(low << offset for offset in range(0, 128, 32))


def _lanes(left: int, right: int, operation: str) -> int:
    result = 0
    for offset in range(0, 128, 32):
        a, b = left >> offset & LANE_MASK, right >> offset & LANE_MASK
        if operation == "add":
            value = (a + b) & LANE_MASK
        elif operation == "subtract":
            value = (a - b) & LANE_MASK
        else:
            value = LANE_MASK if a == b else 0
        result |= value << offset
    return result


def select_words(table: Sequence[int], index: int, *, manual: bool = True) -> list[int]:
    """Return twelve exact raw words; selection uses the low 32 index bits."""
    _words(table, 192)
    if not 0 <= index < RADIX:
        raise ValueError("index must fit an unsigned 64-bit word")
    wanted = index & LANE_MASK
    if not manual:
        return (
            list(table[12 * (wanted - 1) : 12 * wanted])
            if 1 <= wanted <= 16
            else [0] * 12
        )

    one = _lanes(0, VECTOR_MASK, "subtract")
    counter, broadcast = one, _broadcast(wanted)
    accumulators = [0] * 6
    cursor = 0
    for _ in range(16):
        mask = _lanes(counter, broadcast, "equal")
        counter = _lanes(counter, one, "add")
        for half in range(6):
            address = cursor + 2 * half
            vector = table[address] | table[address + 1] << WORD_BITS
            accumulators[half] ^= vector & mask
        cursor += 12
    result = [0] * 12
    for half, vector in enumerate(accumulators):
        result[2 * half] = vector & WORD_MASK
        result[2 * half + 1] = vector >> WORD_BITS
    return result


def extract_window(words: Sequence[int], position: int, *, manual: bool = True) -> int:
    """Read the exact source's six-bit overlapping window at any bit 0–255."""
    _words(words, 4)
    if not 0 <= position < 256:
        raise ValueError("position must be in 0–255")
    if not manual:
        return sum(word << (64 * i) for i, word in enumerate(words)) >> position & 63
    index, offset = divmod(position, WORD_BITS)
    value = words[index] >> offset
    if position < 192:
        # A Go uint64 shifted left by 64 is zero. Preserve that truncation.
        value = (value + ((words[index + 1] << (64 - offset)) & WORD_MASK)) & WORD_MASK
    return value & 63


def booth(window: int, *, manual: bool = True) -> tuple[int, int]:
    """The literal uint64 boothW5; return magnitude 0–16 and sign 0–1."""
    if not 0 <= window < 64:
        raise ValueError("window must fit six bits")
    if not manual:
        return ((window + 1) // 2, 0) if window < 32 else ((64 - window) // 2, 1)
    sign = ~((window >> 5) - 1) & WORD_MASK
    difference = (63 - window) & WORD_MASK
    selected = (difference & sign) | (window & (~sign & WORD_MASK))
    return (selected >> 1) + (selected & 1), sign & 1


@dataclass(frozen=True, slots=True)
class Digit:
    position: int
    window: int
    magnitude: int
    sign: int


def plan(words: Sequence[int], *, manual: bool = True) -> tuple[Digit, ...]:
    """All 52 digits in the caller's actual high-to-low order."""
    _words(words, 4)
    result = []
    for position in range(254, 3, -5):
        window = extract_window(words, position, manual=manual)
        magnitude, sign = booth(window, manual=manual)
        result.append(Digit(position, window, magnitude, sign))
    window = (words[0] << 1) & WORD_MASK & 63
    magnitude, sign = booth(window, manual=manual)
    result.append(Digit(-1, window, magnitude, sign))
    return tuple(result)
