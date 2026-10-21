"""Exact rational arithmetic for the manual Challenge 62 LLL route."""

from __future__ import annotations

from dataclasses import dataclass
from types import NotImplementedType


def _gcd(left: int, right: int) -> int:
    left, right = abs(left), abs(right)
    while right:
        left, right = right, left % right
    return left


@dataclass(frozen=True, slots=True, eq=False, init=False)
class Rational:
    __hash__ = None
    numerator: int
    denominator: int

    def __init__(self, numerator: int = 0, denominator: int = 1) -> None:
        if denominator == 0:
            raise ZeroDivisionError("rational denominator is zero")
        if denominator < 0:
            numerator, denominator = -numerator, -denominator
        common = _gcd(numerator, denominator)
        object.__setattr__(self, "numerator", numerator // common)
        object.__setattr__(self, "denominator", denominator // common)

    @staticmethod
    def _coerce(other: object) -> Rational | NotImplementedType:
        if isinstance(other, Rational):
            return other
        if isinstance(other, int):
            return Rational(other)
        return NotImplemented

    def __add__(self, other: object) -> Rational:
        rhs = self._coerce(other)
        if rhs is NotImplemented:
            return NotImplemented
        return Rational(
            self.numerator * rhs.denominator + rhs.numerator * self.denominator,
            self.denominator * rhs.denominator,
        )

    def __radd__(self, other: object) -> Rational:
        return self + other

    def __neg__(self) -> Rational:
        return Rational(-self.numerator, self.denominator)

    def __sub__(self, other: object) -> Rational:
        rhs = self._coerce(other)
        if rhs is NotImplemented:
            return NotImplemented
        return self + -rhs

    def __rsub__(self, other: object) -> Rational:
        lhs = self._coerce(other)
        if lhs is NotImplemented:
            return NotImplemented
        return lhs - self

    def __mul__(self, other: object) -> Rational:
        rhs = self._coerce(other)
        if rhs is NotImplemented:
            return NotImplemented
        return Rational(
            self.numerator * rhs.numerator,
            self.denominator * rhs.denominator,
        )

    def __rmul__(self, other: object) -> Rational:
        return self * other

    def __truediv__(self, other: object) -> Rational:
        rhs = self._coerce(other)
        if rhs is NotImplemented:
            return NotImplemented
        return Rational(
            self.numerator * rhs.denominator,
            self.denominator * rhs.numerator,
        )

    def __rtruediv__(self, other: object) -> Rational:
        lhs = self._coerce(other)
        if lhs is NotImplemented:
            return NotImplemented
        return lhs / self

    def __abs__(self) -> Rational:
        return Rational(abs(self.numerator), self.denominator)

    def __pow__(self, exponent: int) -> Rational:
        if exponent < 0:
            return Rational(self.denominator, self.numerator) ** -exponent
        return Rational(self.numerator**exponent, self.denominator**exponent)

    def __eq__(self, other: object) -> bool:
        rhs = self._coerce(other)
        if rhs is NotImplemented:
            return NotImplemented
        return (self.numerator, self.denominator) == (
            rhs.numerator,
            rhs.denominator,
        )

    def __lt__(self, other: object) -> bool:
        rhs = self._coerce(other)
        if rhs is NotImplemented:
            return NotImplemented
        return self.numerator * rhs.denominator < rhs.numerator * self.denominator

    def __le__(self, other: object) -> bool:
        rhs = self._coerce(other)
        if rhs is NotImplemented:
            return NotImplemented
        return self.numerator * rhs.denominator <= rhs.numerator * self.denominator

    def __gt__(self, other: object) -> bool:
        rhs = self._coerce(other)
        if rhs is NotImplemented:
            return NotImplemented
        return self.numerator * rhs.denominator > rhs.numerator * self.denominator

    def __ge__(self, other: object) -> bool:
        rhs = self._coerce(other)
        if rhs is NotImplemented:
            return NotImplemented
        return self.numerator * rhs.denominator >= rhs.numerator * self.denominator
