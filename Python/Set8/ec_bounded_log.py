"""Deterministic elliptic-curve baby-step/giant-step interval completion."""

from math import isqrt

from Python.Set8.elliptic_curve import WEIERSTRASS, Point
from Python.Set8.number_theory import inverse


def integer_sqrt_manual(value: int) -> int:
    """Newton's integer square root using arithmetic alone."""
    if value < 0:
        raise ValueError("square root requires a nonnegative integer")
    if value < 2:
        return value
    estimate = value
    while True:
        next_estimate = (estimate + value // estimate) // 2
        if next_estimate >= estimate:
            return estimate
        estimate = next_estimate


def add_manual(left: Point, right: Point) -> Point:
    """Affine curve addition through the project's extended-Euclid inverse."""
    if left is None:
        return right
    if right is None:
        return left
    prime = WEIERSTRASS.prime
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % prime == 0:
        return None
    if left == right:
        numerator, denominator = 3 * x1 * x1 + WEIERSTRASS.a, 2 * y1
    else:
        numerator, denominator = y2 - y1, x2 - x1
    slope = numerator * inverse(denominator, prime) % prime
    x3 = (slope * slope - x1 - x2) % prime
    return x3, (slope * (x1 - x3) - y1) % prime


def scale_manual(point: Point, scalar: int) -> Point:
    if not WEIERSTRASS.contains(point):
        raise ValueError("scalar multiplication requires a point on the curve")
    if scalar < 0:
        return scale_manual(WEIERSTRASS.negate(point), -scalar)
    result: Point = None
    while scalar:
        if scalar & 1:
            result = add_manual(result, point)
        point = add_manual(point, point)
        scalar >>= 1
    return result


class FirstBabyTable:
    """First-insert point table with explicit linear probing and no dict hash."""

    def __init__(self, width: int) -> None:
        if width < 1:
            raise ValueError("baby table width must be positive")
        capacity = 1
        while capacity < 2 * width:
            capacity <<= 1
        self._slots: list[tuple[Point, int] | None] = [None] * capacity
        self._mask = capacity - 1

    def _slot(self, point: Point) -> int:
        if point is None:
            return 0
        x, y = point
        return (x ^ (x >> 61) ^ y ^ (y >> 59)) & self._mask

    def insert_first(self, point: Point, index: int) -> None:
        slot = self._slot(point)
        for _ in range(len(self._slots)):
            entry = self._slots[slot]
            if entry is None:
                self._slots[slot] = point, index
                return
            if entry[0] == point:
                return
            slot = (slot + 1) & self._mask
        raise OverflowError("baby table is full")

    def lookup(self, point: Point) -> int | None:
        slot = self._slot(point)
        for _ in range(len(self._slots)):
            entry = self._slots[slot]
            if entry is None:
                return None
            if entry[0] == point:
                return entry[1]
            slot = (slot + 1) & self._mask
        return None


def bounded_log(base: Point, target: Point, upper: int, *, manual: bool = False) -> int:
    """Find ``n <= upper`` with ``n * base == target``, or reject the interval.

    The manual route uses explicit curve arithmetic and a first-insert table
    with linear probing. The final scalar multiplication checks the answer
    independently of the table lookup.
    """
    if (
        base is None
        or not WEIERSTRASS.contains(base)
        or not WEIERSTRASS.contains(target)
    ):
        raise ValueError("bounded log requires points on the curve and a finite base")
    if upper < 0:
        raise ValueError("bounded log requires a nonnegative upper bound")
    if target is None:
        return 0
    add = add_manual if manual else lambda left, right: WEIERSTRASS.add(
        left, right, validate=False
    )
    width = (integer_sqrt_manual(upper) if manual else isqrt(upper)) + 1
    if manual:
        table = FirstBabyTable(width)
        insert, lookup = table.insert_first, table.lookup
    else:
        babies: dict[Point, int] = {}
        insert, lookup = babies.setdefault, babies.get
    point: Point = None
    for baby in range(width):
        insert(point, baby)
        point = add(point, base)
    stride = WEIERSTRASS.negate(point)
    point = target
    for giant in range(width):
        baby = lookup(point)
        if baby is not None:
            candidate = giant * width + baby
            if (
                candidate <= upper
                and (
                    scale_manual(base, candidate)
                    if manual
                    else WEIERSTRASS.scale(base, candidate, validate=False)
                )
                == target
            ):
                return candidate
        point = add(point, stride)
    raise ValueError("target has no discrete logarithm in the stated interval")
