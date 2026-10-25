"""Reduced Jacobian updates, windows and zero-aware batch decoding.

Group correspondence uses valid curve points in odd characteristic.
Coordinate decoding alone requires canonical denominators.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from .number_theory import inverse

AffinePoint = tuple[int, int] | None


@dataclass(frozen=True, slots=True)
class JacobianPoint:
    """Coordinates X/Z², Y/Z³; Z=0 encodes infinity."""

    x: int = 0
    y: int = 1
    z: int = 0


def double(point: JacobianPoint, prime: int, a: int) -> JacobianPoint:
    """Reduced Jacobian doubling; zero ordinate or denominator gives infinity."""
    if not point.z or not point.y:
        return JacobianPoint()
    xx = point.x * point.x % prime
    yy = point.y * point.y % prime
    yyyy = yy * yy % prime
    s = 4 * point.x * yy % prime
    zz = point.z * point.z % prime
    m = (3 * xx + a * zz * zz) % prime
    x = (m * m - 2 * s) % prime
    return JacobianPoint(
        x,
        (m * (s - x) - 8 * yyyy) % prime,
        2 * point.y * point.z % prime,
    )


def add_fixed(
    left: JacobianPoint, right: AffinePoint, prime: int, a: int
) -> JacobianPoint:
    """Add a fixed affine point, including equality and opposite-point branches."""
    if right is None:
        return left
    if not left.z:
        return JacobianPoint(*right, 1)
    zz = left.z * left.z % prime
    u = right[0] * zz % prime
    s = right[1] * left.z * zz % prime
    h, r = (u - left.x) % prime, (s - left.y) % prime
    if not h:
        return double(left, prime, a) if not r else JacobianPoint()
    hh = h * h % prime
    hhh = h * hh % prime
    v = left.x * hh % prime
    x = (r * r - hhh - 2 * v) % prime
    return JacobianPoint(
        x,
        (r * (v - x) - left.y * hhh) % prime,
        left.z * h % prime,
    )


def walk(
    start: JacobianPoint, step: AffinePoint, count: int, prime: int, a: int
) -> tuple[list[JacobianPoint], JacobianPoint]:
    """Store each current point before updating, and return the next cursor."""
    if count < 0:
        raise ValueError("window length must be nonnegative")
    points: list[JacobianPoint] = []
    current = start
    for _ in range(count):
        points.append(current)
        current = add_fixed(current, step, prime, a)
    return points, current


def batch_inverses(
    values: Sequence[int], prime: int, *, manual: bool = False
) -> list[int]:
    """Invert canonical denominators with one inversion; retain zeros in place.

    Primality is an input precondition. The manual route uses extended Euclid;
    the independent reference route uses Python's native modular inverse.
    """
    if prime <= 1:
        raise ValueError("modulus must exceed one")
    prefixes: list[int] = []
    product = 1
    for value in values:
        if not 0 <= value < prime:
            raise ValueError("denominators must be canonical")
        prefixes.append(product)
        if value:
            product = product * value % prime
    reciprocal = inverse(product, prime) if manual else pow(product, -1, prime)
    result = [0] * len(values)
    for index in range(len(values) - 1, -1, -1):
        value = values[index]
        if value:
            result[index] = reciprocal * prefixes[index] % prime
            reciprocal = reciprocal * value % prime
    return result


def batch_affine(
    points: Sequence[JacobianPoint], prime: int, *, manual: bool = False
) -> list[AffinePoint]:
    """Decode an ordered batch with a single field inversion."""
    reciprocals = batch_inverses([point.z for point in points], prime, manual=manual)
    result: list[AffinePoint] = []
    for point, reciprocal in zip(points, reciprocals, strict=True):
        if not reciprocal:
            result.append(None)
            continue
        square = reciprocal * reciprocal % prime
        result.append((point.x * square % prime, point.y * square * reciprocal % prime))
    return result


def batch_x(
    points: Sequence[JacobianPoint],
    prime: int,
    scale: int = 1,
    shift: int = 0,
    *,
    manual: bool = False,
) -> list[int]:
    """Decode scaled/shifted x coordinates, retaining infinity as zero."""
    reciprocals = batch_inverses([point.z for point in points], prime, manual=manual)
    result = [0] * len(points)
    for index, (point, reciprocal) in enumerate(zip(points, reciprocals, strict=True)):
        if reciprocal:
            x = point.x * reciprocal * reciprocal % prime
            result[index] = (x * scale - shift) % prime
    return result
