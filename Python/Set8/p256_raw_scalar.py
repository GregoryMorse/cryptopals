"""The complete historical raw scalar caller, preserving every intermediate.

The default route uses manual word arithmetic and scans. The efficient
reference route retains integer products and direct table access. Neither
route repairs the original formulas or normalizes their raw coordinates.
"""

from dataclasses import dataclass

from . import p256_window_select as windows
from . import p256_window_table as points

RawPoint = points.RawPoint
MODULUS, PRIME = points.MODULUS, points.PRIME
WORD_MASK = (1 << 64) - 1
VECTOR_MASK = (1 << 128) - 1


def _check(point: RawPoint) -> None:
    if len(point) != 3 or any(not 0 <= value < MODULUS for value in point):
        raise ValueError("a raw point must contain three unsigned 256-bit values")


def _words(point: RawPoint) -> list[int]:
    return [
        coordinate >> (64 * i) & WORD_MASK for coordinate in point for i in range(4)
    ]


def _point(words: list[int]) -> RawPoint:
    return tuple(sum(words[4 * c + i] << (64 * i) for i in range(4)) for c in range(3))


def negate(point: RawPoint, sign: int, *, manual: bool = True) -> RawPoint:
    """Standalone correction-free p-y, with the full 64-bit sign condition."""
    _check(point)
    if not 0 <= sign < 1 << 64:
        raise ValueError("sign must fit an unsigned 64-bit word")
    if not manual:
        return (
            point[0],
            point[1] if sign == 0 else (PRIME - point[1]) % MODULUS,
            point[2],
        )
    original = [point[1] >> (64 * i) & WORD_MASK for i in range(4)]
    borrow, result = 0, []
    retain = WORD_MASK if sign == 0 else 0
    for i, word in enumerate(original):
        difference = (PRIME >> (64 * i) & WORD_MASK) - word - borrow
        borrow = int(difference < 0)
        candidate = difference & WORD_MASK
        result.append((word & retain) | (candidate & (retain ^ WORD_MASK)))
    ordinate = sum(word << (64 * i) for i, word in enumerate(result))
    return point[0], ordinate, point[2]


def move(
    left: RawPoint, right: RawPoint, condition: int, *, manual: bool = True
) -> RawPoint:
    """Copy right iff the condition's low 32 bits are zero; otherwise left."""
    _check(left)
    _check(right)
    if not 0 <= condition < 1 << 64:
        raise ValueError("condition must fit an unsigned 64-bit word")
    if not manual:
        return right if condition & ((1 << 32) - 1) == 0 else left
    mask = VECTOR_MASK if condition & ((1 << 32) - 1) == 0 else 0
    a, b, output = _words(left), _words(right), []
    for offset in range(0, 12, 2):
        x = a[offset] | a[offset + 1] << 64
        y = b[offset] | b[offset + 1] << 64
        vector = (x & (mask ^ VECTOR_MASK)) ^ (y & mask)
        output.extend((vector & WORD_MASK, vector >> 64))
    return _point(output)


@dataclass(frozen=True, slots=True)
class Step:
    position: int
    window: int
    magnitude: int
    sign: int
    zero_before: int
    zero_after: int
    values: tuple[RawPoint, ...]


@dataclass(frozen=True, slots=True)
class Run:
    table: tuple[int, ...]
    initial: RawPoint
    initial_magnitude: int
    steps: tuple[Step, ...]

    @property
    def point(self) -> RawPoint:
        return self.steps[-1].values[-1]


def calculate(point: RawPoint, scalar: int, *, manual: bool = True) -> Run:
    """All 52 source windows, with the actual final non-update of zero."""
    _check(point)
    if not 0 <= scalar < MODULUS:
        raise ValueError("scalar must fit 256 unsigned bits")
    table = points.build_words(point, manual=manual)
    scalar_words = [scalar >> (64 * i) & WORD_MASK for i in range(4)]
    index = 254
    magnitude, _ = windows.booth(
        windows.extract_window(scalar_words, index, manual=manual), manual=manual
    )
    current = _point(windows.select_words(table, magnitude, manual=manual))
    initial, initial_magnitude, zero_flag = current, magnitude, magnitude
    steps = []

    def step(position: int, window: int, *, update_zero: bool) -> None:
        nonlocal current, zero_flag
        values = []
        doubled = current
        for _ in range(5):
            doubled = points.double(doubled, manual=manual)
            values.append(doubled)
        magnitude, sign = windows.booth(window, manual=manual)
        selected = _point(windows.select_words(table, magnitude, manual=manual))
        signed = negate(selected, sign, manual=manual)
        added = points.add(doubled, signed, manual=manual)
        kept = move(added, doubled, magnitude, manual=manual)
        current = move(kept, signed, zero_flag, manual=manual)
        values.extend((selected, signed, added, kept, current))
        after = zero_flag | magnitude if update_zero else zero_flag
        steps.append(
            Step(position, window, magnitude, sign, zero_flag, after, tuple(values))
        )
        zero_flag = after

    while index > 4:
        index -= 5
        step(
            index,
            windows.extract_window(scalar_words, index, manual=manual),
            update_zero=True,
        )
    step(-1, scalar_words[0] << 1 & WORD_MASK & 63, update_zero=False)
    return Run(tuple(table), initial, initial_magnitude, tuple(steps))


def multiply(point: RawPoint, scalar: int, *, manual: bool = True) -> RawPoint:
    return calculate(point, scalar, manual=manual).point
