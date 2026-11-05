"""Auditable affine elliptic curves and the RFC-style Montgomery ladder."""

from dataclasses import dataclass

from .number_theory import inverse, pow_mod_manual
from .prime_field import legendre_manual, square_root_manual

Point = tuple[int, int] | None


def legendre(value: int, prime: int) -> int:
    """Euler's criterion for an odd prime, using native exponentiation."""
    if prime < 3 or prime % 2 == 0:
        raise ValueError("expected an odd prime")
    symbol = pow(value % prime, (prime - 1) // 2, prime)
    return -1 if symbol == prime - 1 else symbol


def tonelli_shanks(value: int, prime: int) -> int | None:
    """Return a canonical square root, or ``None`` for a nonsquare."""
    if prime < 2:
        raise ValueError("expected a prime")
    value %= prime
    if value == 0:
        return 0
    if prime == 2:
        return value
    if legendre(value, prime) != 1:
        return None
    if prime % 4 == 3:
        root = pow(value, (prime + 1) // 4, prime)
        return min(root, prime - root)
    odd, power = prime - 1, 0
    while odd % 2 == 0:
        power += 1
        odd //= 2
    nonresidue = 2
    while legendre(nonresidue, prime) != -1:
        nonresidue += 1
    root = pow(value, (odd + 1) // 2, prime)
    residue = pow(value, odd, prime)
    factor = pow(nonresidue, odd, prime)
    exponent = power
    while residue != 1:
        index, square = 0, residue
        while square != 1:
            square = square * square % prime
            index += 1
            if index == exponent:
                raise ArithmeticError("Tonelli-Shanks invariant failed")
        adjustment = pow(factor, 1 << (exponent - index - 1), prime)
        root = root * adjustment % prime
        residue = residue * adjustment * adjustment % prime
        factor = adjustment * adjustment % prime
        exponent = index
    return min(root, prime - root)


@dataclass(frozen=True)
class WeierstrassCurve:
    prime: int
    a: int
    b: int
    manual: bool = False

    def contains(self, point: Point) -> bool:
        if point is None:
            return True
        x, y = point
        return (
            0 <= x < self.prime
            and 0 <= y < self.prime
            and (y * y - (x * x * x + self.a * x + self.b)) % self.prime == 0
        )

    def negate(self, point: Point) -> Point:
        return None if point is None else (point[0], -point[1] % self.prime)

    def add(self, left: Point, right: Point, *, validate: bool = True) -> Point:
        if validate and (not self.contains(left) or not self.contains(right)):
            raise ValueError("point is not on this curve")
        if left is None:
            return right
        if right is None:
            return left
        x1, y1 = left
        x2, y2 = right
        if x1 == x2 and (y1 + y2) % self.prime == 0:
            return None
        if left == right:
            if y1 == 0:
                return None
            numerator, denominator = 3 * x1 * x1 + self.a, 2 * y1
        else:
            numerator, denominator = y2 - y1, x2 - x1
        reciprocal = (
            inverse(denominator, self.prime)
            if self.manual
            else pow(denominator, -1, self.prime)
        )
        slope = numerator * reciprocal
        slope %= self.prime
        x3 = (slope * slope - x1 - x2) % self.prime
        result = (x3, (slope * (x1 - x3) - y1) % self.prime)
        if validate and not self.contains(result):
            raise ArithmeticError("addition left the curve")
        return result

    def scale(self, point: Point, scalar: int, *, validate: bool = True) -> Point:
        if validate and not self.contains(point):
            raise ValueError("point is not on this curve")
        if scalar < 0:
            return self.scale(self.negate(point), -scalar, validate=validate)
        result: Point = None
        addend = point
        while scalar:
            if scalar & 1:
                result = self.add(result, addend, validate=False)
            addend = self.add(addend, addend, validate=False)
            scalar >>= 1
        return result

    def point_from_x(self, x: int, *, manual: bool = False) -> Point:
        x %= self.prime
        square_root = square_root_manual if manual or self.manual else tonelli_shanks
        root = square_root(x * x * x + self.a * x + self.b, self.prime)
        return None if root is None else (x, root)


@dataclass(frozen=True)
class MontgomeryCurve:
    prime: int
    a: int

    def rhs(self, u: int) -> int:
        return (u**3 + self.a * u * u + u) % self.prime

    def is_curve_coordinate(self, u: int, *, manual: bool = False) -> bool:
        character = legendre_manual if manual else legendre
        return character(self.rhs(u), self.prime) >= 0

    def ladder(self, u: int, scalar: int, *, manual: bool = False) -> int:
        """Fixed-width projective arithmetic, with a handwritten power route."""
        if scalar < 0:
            raise ValueError("scalar must be nonnegative")
        p = self.prime
        width = p.bit_length()
        if scalar.bit_length() > width:
            raise ValueError("scalar exceeds the fixed ladder width")
        power = pow_mod_manual if manual else pow
        u %= p
        u2, w2 = 1, 0
        u3, w3 = u, 1
        # Fixed field-size loop: its control flow is independent of the scalar.
        for index in reversed(range(width)):
            bit = (scalar >> index) & 1
            if bit:
                u2, u3 = u3, u2
                w2, w3 = w3, w2
            u3, w3 = (
                power(u2 * u3 - w2 * w3, 2, p),
                u * power(u2 * w3 - w2 * u3, 2, p) % p,
            )
            u2_squared, w2_squared = u2 * u2 % p, w2 * w2 % p
            u2, w2 = (
                power(u2_squared - w2_squared, 2, p),
                4 * u2 * w2 * (u2_squared + self.a * u2 * w2 + w2_squared) % p,
            )
            if bit:
                u2, u3 = u3, u2
                w2, w3 = w3, w2
        return u2 * power(w2, p - 2, p) % p


FIELD = 233970423115425145524320034830162017933
CURVE_ORDER = 233970423115425145498902418297807005944
BASE_ORDER = 29246302889428143187362802287225875743
BASE_POINT = (182, 85518893674295321206118380980485522083)
WEIERSTRASS = WeierstrassCurve(FIELD, -95051, 11279326)
MONTGOMERY = MontgomeryCurve(FIELD, 534)
