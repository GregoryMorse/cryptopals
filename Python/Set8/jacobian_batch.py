"""Zero-aware projective batch decoding over a certified prime field."""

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
