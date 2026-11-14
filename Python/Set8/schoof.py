"""Schoof point counting for short Weierstrass curves over prime fields.

The trace modulo each auxiliary prime is found by evaluating Frobenius on
the corresponding division-polynomial torsion ring. CRT and Hasse's bound
then select the unique integer trace. No published curve order is an input.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from math import isqrt

from Python.Set5.arithmetic import integer_root, is_probable_prime
from Python.Set8.division_polynomials import (
    Polynomial,
    _convolution,
    add,
    divide,
    division_polynomial,
    gcd,
    multiply,
    negate,
    normalize,
    power_mod,
)
from Python.Set8.number_theory import integer_sqrt_manual, inverse
from Python.Set8.schoof_primes import next_prime as next_prime_manual
from Python.Set8.schoof_primes import select_odd_auxiliaries


def _next_prime(value: int) -> int:
    candidate = value + 1
    while not is_probable_prime(candidate):
        candidate += 1
    return candidate


@dataclass(frozen=True)
class PointCountCertificate:
    field: int
    a: int
    b: int
    order: int
    trace: int
    modulus: int
    residues: tuple[tuple[int, int], ...]


class _PolynomialQuotient:
    """F_p[x] modulo a monic polynomial; coefficients are low degree first."""

    _FAST_REDUCTION_DEGREE = 96

    def __init__(self, prime: int, modulus: tuple[int, ...]) -> None:
        self.prime = prime
        lead_inverse = inverse(modulus[-1], prime)
        self.modulus = tuple((c * lead_inverse) % prime for c in modulus)
        self.degree = len(modulus) - 1
        self._reverse_inverse: tuple[int, ...] = (1,)

    def _reduce_schoolbook(self, coefficients: tuple[int, ...]) -> tuple[int, ...]:
        values = [c % self.prime for c in coefficients]
        for index in range(len(values) - 1, self.degree - 1, -1):
            leading = values[index]
            if leading:
                for offset, coefficient in enumerate(self.modulus[:-1]):
                    values[index - self.degree + offset] = (
                        values[index - self.degree + offset] - leading * coefficient
                    ) % self.prime
        values = values[: self.degree]
        while values and values[-1] == 0:
            values.pop()
        return tuple(values)

    def _inverse_reversed_modulus(self, length: int) -> tuple[int, ...]:
        """Invert the reversed monic modulus modulo x^length by Newton steps."""
        inverse = self._reverse_inverse
        reversed_modulus = self.modulus[::-1]
        while len(inverse) < length:
            width = min(2 * len(inverse), length)
            product = _convolution(reversed_modulus[:width], inverse)
            correction = tuple(
                (
                    (2 if index == 0 else 0)
                    - (product[index] if index < len(product) else 0)
                )
                % self.prime
                for index in range(width)
            )
            inverse = tuple(
                coefficient % self.prime
                for coefficient in _convolution(inverse, correction)[:width]
            )
        self._reverse_inverse = inverse
        return inverse[:length]

    def _reduce_fast(self, coefficients: tuple[int, ...]) -> tuple[int, ...]:
        values = tuple(coefficient % self.prime for coefficient in coefficients)
        if len(values) <= self.degree:
            return normalize(values, self.prime)
        quotient_length = len(values) - self.degree
        reverse_high = tuple(reversed(values[-quotient_length:]))
        inverse = self._inverse_reversed_modulus(quotient_length)
        quotient_reverse = tuple(
            coefficient % self.prime
            for coefficient in _convolution(reverse_high, inverse)[:quotient_length]
        )
        quotient = tuple(reversed(quotient_reverse))
        product = _convolution(quotient, self.modulus)
        if any(
            (values[index] - product[index]) % self.prime
            for index in range(self.degree, len(values))
        ):
            raise ArithmeticError("fast quotient failed to cancel its leading cells")
        return normalize(
            tuple(
                (values[index] - product[index]) % self.prime
                for index in range(self.degree)
            ),
            self.prime,
        )

    def reduce(self, coefficients: tuple[int, ...]) -> tuple[int, ...]:
        if self.degree >= self._FAST_REDUCTION_DEGREE:
            return self._reduce_fast(coefficients)
        return self._reduce_schoolbook(coefficients)

    def add(self, left: tuple[int, ...], right: tuple[int, ...]) -> tuple[int, ...]:
        return self.reduce(
            tuple(
                (left[i] if i < len(left) else 0) + (right[i] if i < len(right) else 0)
                for i in range(max(len(left), len(right)))
            )
        )

    def neg(self, value: tuple[int, ...]) -> tuple[int, ...]:
        return tuple((-coefficient) % self.prime for coefficient in value)

    def mul(self, left: tuple[int, ...], right: tuple[int, ...]) -> tuple[int, ...]:
        return self.reduce(_convolution(left, right))

    def power(self, value: tuple[int, ...], exponent: int) -> tuple[int, ...]:
        """Binary power in F_p[x]/(modulus), reusing its cached reduction."""
        if exponent < 0:
            raise ValueError("exponent must be nonnegative")
        result = (1,)
        while exponent:
            if exponent & 1:
                result = self.mul(result, value)
            value = self.mul(value, value)
            exponent >>= 1
        return result


_Element = tuple[tuple[int, ...], tuple[int, ...]]
_ProjectivePoint = tuple[_Element, _Element, _Element]


class _TorsionRing:
    """F_p[x,y]/(psi_l(x), yÂ²-xÂ³-ax-b)."""

    def __init__(self, prime: int, a: int, b: int, division_polynomial: Polynomial):
        self.polys = _PolynomialQuotient(prime, division_polynomial)
        self.zero: _Element = ((), ())
        self.one: _Element = ((1,), ())
        self.x: _Element = (self.polys.reduce((0, 1)), ())
        self.y: _Element = ((), (1,))
        self.f = self.polys.reduce((b, a, 0, 1))
        self.a: _Element = (self.polys.reduce((a,)), ())

    def add(self, left: _Element, right: _Element) -> _Element:
        return self.polys.add(left[0], right[0]), self.polys.add(left[1], right[1])

    def neg(self, value: _Element) -> _Element:
        return self.polys.neg(value[0]), self.polys.neg(value[1])

    def sub(self, left: _Element, right: _Element) -> _Element:
        return self.add(left, self.neg(right))

    def mul(self, left: _Element, right: _Element) -> _Element:
        p = self.polys
        return (
            p.add(p.mul(left[0], right[0]), p.mul(p.mul(left[1], right[1]), self.f)),
            p.add(p.mul(left[0], right[1]), p.mul(left[1], right[0])),
        )

    def scale(self, value: _Element, scalar: int) -> _Element:
        constant: _Element = ((scalar % self.polys.prime,), ())
        return self.mul(value, constant)

    def power(self, value: _Element, exponent: int) -> _Element:
        if exponent < 0:
            raise ValueError("exponent must be nonnegative")
        result = self.one
        while exponent:
            if exponent & 1:
                result = self.mul(result, value)
            value = self.mul(value, value)
            exponent >>= 1
        return result

    def infinity(self) -> _ProjectivePoint:
        return self.zero, self.one, self.zero

    def double(self, point: _ProjectivePoint) -> _ProjectivePoint:
        x, y, z = point
        if z == self.zero or y == self.zero:
            return self.infinity()
        xx = self.mul(x, x)
        yy = self.mul(y, y)
        yyyy = self.mul(yy, yy)
        s = self.scale(self.mul(x, yy), 4)
        z2 = self.mul(z, z)
        m = self.add(self.scale(xx, 3), self.mul(self.a, self.mul(z2, z2)))
        x3 = self.sub(self.mul(m, m), self.scale(s, 2))
        y3 = self.sub(self.mul(m, self.sub(s, x3)), self.scale(yyyy, 8))
        z3 = self.scale(self.mul(y, z), 2)
        return x3, y3, z3

    def add_points(
        self, left: _ProjectivePoint, right: _ProjectivePoint
    ) -> _ProjectivePoint:
        x1, y1, z1 = left
        x2, y2, z2 = right
        if z1 == self.zero:
            return right
        if z2 == self.zero:
            return left
        z1_sq = self.mul(z1, z1)
        z2_sq = self.mul(z2, z2)
        u1 = self.mul(x1, z2_sq)
        u2 = self.mul(x2, z1_sq)
        s1 = self.mul(y1, self.mul(z2, z2_sq))
        s2 = self.mul(y2, self.mul(z1, z1_sq))
        h = self.sub(u2, u1)
        r = self.sub(s2, s1)
        if h == self.zero:
            return self.double(left) if r == self.zero else self.infinity()
        h2 = self.mul(h, h)
        h3 = self.mul(h, h2)
        u1h2 = self.mul(u1, h2)
        x3 = self.sub(self.sub(self.mul(r, r), h3), self.scale(u1h2, 2))
        y3 = self.sub(self.mul(r, self.sub(u1h2, x3)), self.mul(s1, h3))
        return x3, y3, self.mul(self.mul(h, z1), z2)

    def scale_point(self, point: _ProjectivePoint, scalar: int) -> _ProjectivePoint:
        result = self.infinity()
        while scalar:
            if scalar & 1:
                result = self.add_points(result, point)
            point = self.double(point)
            scalar >>= 1
        return result

    def same_point(self, left: _ProjectivePoint, right: _ProjectivePoint) -> bool:
        x1, y1, z1 = left
        x2, y2, z2 = right
        if z1 == self.zero or z2 == self.zero:
            return z1 == self.zero and z2 == self.zero
        z1_sq = self.mul(z1, z1)
        z2_sq = self.mul(z2, z2)
        return self.mul(x1, z2_sq) == self.mul(x2, z1_sq) and self.mul(
            y1, self.mul(z2, z2_sq)
        ) == self.mul(y2, self.mul(z1, z1_sq))


def _polynomial_inverse_mod(
    value: Polynomial, modulus: Polynomial, prime: int
) -> Polynomial:
    """Extended Euclid in F_p[x], for a value coprime to the modulus."""
    old_remainder, remainder = modulus, value
    old_coefficient, coefficient = (), (1,)
    while remainder:
        quotient, next_remainder = divide(old_remainder, remainder, prime)
        old_remainder, remainder = remainder, next_remainder
        old_coefficient, coefficient = (
            coefficient,
            add(
                old_coefficient,
                negate(multiply(quotient, coefficient, prime), prime),
                prime,
            ),
        )
    if len(old_remainder) != 1:
        raise ZeroDivisionError(
            "polynomial is not invertible modulo the torsion factor"
        )
    scaled = multiply(old_coefficient, (inverse(old_remainder[0], prime),), prime)
    result = divide(scaled, modulus, prime)[1]
    product = multiply(value, result, prime)
    quotient, remainder = divide(product, modulus, prime)
    if (
        remainder != (1,)
        or add(multiply(quotient, modulus, prime), remainder, prime) != product
    ):
        raise ArithmeticError("extended-Euclid inverse failed its Bézout certificate")
    return result


def _polynomial_derivative(value: Polynomial, prime: int) -> Polynomial:
    return normalize(
        tuple(index * coefficient for index, coefficient in enumerate(value) if index),
        prime,
    )


class _SplitTorsionComponent(Exception):
    def __init__(self, value: _Element) -> None:
        self.value = value


class _TorsionComponent(_TorsionRing):
    """A torsion factor with branches certified zero or invertible.

    A linear component sets y to a polynomial root of y² = x³ + ax + b;
    a quadratic component retains the original pair representation.
    """

    def __init__(
        self,
        prime: int,
        a: int,
        b: int,
        modulus: Polynomial,
        y_root: Polynomial | None = None,
    ) -> None:
        super().__init__(prime, a, b, modulus)
        self._curve_a = a
        self._curve_b = b
        # A certified inverse is tied to this component's modulus. Reusing
        # that positive unit check avoids repeating extended Euclid during
        # the trace scan; child components start with an empty cache.
        self._known_units: set[_Element] = set()
        self.y_root = None if y_root is None else self.polys.reduce(y_root)
        if self.y_root is not None:
            if self.polys.mul(self.y_root, self.y_root) != self.f:
                raise ArithmeticError(
                    "linear torsion component violates curve equation"
                )
            self.y = (self.y_root, ())

    def project(self, value: _Element) -> _Element:
        constant = self.polys.reduce(value[0])
        times_y = self.polys.reduce(value[1])
        if self.y_root is not None:
            return self.polys.add(constant, self.polys.mul(times_y, self.y_root)), ()
        return constant, times_y

    def frobenius_points(self, field: int) -> tuple[_ProjectivePoint, _ProjectivePoint]:
        """Use y^(p^k) = y*f^((p^k-1)/2) for odd p and k=1,2."""
        if field % 2 != 1:
            raise ValueError("odd field characteristic required")
        x_to_p = self.polys.power(self.x[0], field)
        x_to_p_squared = self.polys.power(x_to_p, field)
        half_factor = self.polys.power(self.f, (field - 1) // 2)
        second_factor = self.polys.mul(
            half_factor, self.polys.power(half_factor, field)
        )
        y_to_p = self.project(((), half_factor))
        y_to_p_squared = self.project(((), second_factor))
        return (
            ((x_to_p, ()), y_to_p, self.one),
            ((x_to_p_squared, ()), y_to_p_squared, self.one),
        )

    def _norm(self, value: _Element) -> Polynomial:
        constant, times_y = value
        return self.polys.add(
            self.polys.mul(constant, constant),
            self.polys.neg(self.polys.mul(self.polys.mul(times_y, times_y), self.f)),
        )

    def _is_zero(self, value: _Element) -> bool:
        if value == self.zero:
            return True
        if value in self._known_units:
            return False
        try:
            _polynomial_inverse_mod(
                self._norm(value), self.polys.modulus, self.polys.prime
            )
        except ZeroDivisionError as cause:
            raise _SplitTorsionComponent(value) from cause
        self._known_units.add(value)
        return False

    def _child(
        self, modulus: Polynomial, y_root: Polynomial | None = None
    ) -> _TorsionComponent:
        if self.y_root is not None:
            y_root = self.y_root
        return _TorsionComponent(
            self.polys.prime, self._curve_a, self._curve_b, modulus, y_root
        )

    def split(self, value: _Element) -> tuple[_TorsionComponent, ...]:
        """Refine a component until the tested element is zero or a unit."""
        modulus = self.polys.modulus
        prime = self.polys.prime
        norm = self._norm(value)
        common = gcd(norm, modulus, prime)
        if common == (1,):
            raise AssertionError("a unit cannot request a component split")
        if common != modulus:
            quotient, remainder = divide(modulus, common, prime)
            if (
                remainder
                or multiply(common, quotient, prime) != modulus
                or divide(norm, common, prime)[1]
            ):
                raise AssertionError("gcd failed its factor certificates")
            if (
                len(common) <= 1
                or len(quotient) <= 1
                or common[-1] % prime == 0
                or quotient[-1] % prime == 0
            ):
                raise ArithmeticError("polynomial split must lower both child degrees")
            return self._child(common), self._child(quotient)
        if norm:
            raise ArithmeticError("zero-norm split lacks a polynomial certificate")
        if self.y_root is not None:
            raise ArithmeticError("nonzero nilpotent in a linear torsion factor")
        constant, times_y = value
        y_common = gcd(times_y, modulus, prime)
        if y_common != (1,):
            if y_common == modulus:
                raise ArithmeticError("nonzero nilpotent in a quadratic torsion factor")
            quotient, remainder = divide(modulus, y_common, prime)
            if (
                remainder
                or multiply(y_common, quotient, prime) != modulus
                or divide(times_y, y_common, prime)[1]
            ):
                raise AssertionError("y-coefficient gcd failed its factor certificates")
            if (
                len(y_common) <= 1
                or len(quotient) <= 1
                or y_common[-1] % prime == 0
                or quotient[-1] % prime == 0
            ):
                raise ArithmeticError("polynomial split must lower both child degrees")
            return self._child(y_common), self._child(quotient)
        inverse_y = _polynomial_inverse_mod(times_y, modulus, prime)
        root = self.polys.mul(self.polys.neg(constant), inverse_y)
        opposite = self.polys.neg(root)
        if root == opposite:
            raise ArithmeticError("repeated y root in an odd-torsion component")
        return self._child(modulus, root), self._child(modulus, opposite)

    def double(self, point: _ProjectivePoint) -> _ProjectivePoint:
        if self._is_zero(point[2]) or self._is_zero(point[1]):
            return self.infinity()
        return super().double(point)

    def add_points(
        self, left: _ProjectivePoint, right: _ProjectivePoint
    ) -> _ProjectivePoint:
        if self._is_zero(left[2]):
            return right
        if self._is_zero(right[2]):
            return left
        z1_sq = self.mul(left[2], left[2])
        z2_sq = self.mul(right[2], right[2])
        h = self.sub(self.mul(right[0], z1_sq), self.mul(left[0], z2_sq))
        if self._is_zero(h):
            r = self.sub(
                self.mul(right[1], self.mul(left[2], z1_sq)),
                self.mul(left[1], self.mul(right[2], z2_sq)),
            )
            return self.double(left) if self._is_zero(r) else self.infinity()
        return super().add_points(left, right)

    def same_point(self, left: _ProjectivePoint, right: _ProjectivePoint) -> bool:
        left_zero = self._is_zero(left[2])
        right_zero = self._is_zero(right[2])
        if left_zero or right_zero:
            return left_zero and right_zero
        z1_sq = self.mul(left[2], left[2])
        z2_sq = self.mul(right[2], right[2])
        x_difference = self.sub(self.mul(left[0], z2_sq), self.mul(right[0], z1_sq))
        if not self._is_zero(x_difference):
            return False
        y_difference = self.sub(
            self.mul(left[1], self.mul(right[2], z2_sq)),
            self.mul(right[1], self.mul(left[2], z1_sq)),
        )
        return self._is_zero(y_difference)


def _trace_on_component(ring: _TorsionComponent, field: int, ell: int) -> int:
    """Restart after a split so every operation uses the correct local branch."""
    try:
        point = (ring.x, ring.y, ring.one)
        frobenius, frobenius_twice = ring.frobenius_points(field)
        target = ring.add_points(frobenius_twice, ring.scale_point(point, field % ell))
        matches: list[int] = []
        candidate = ring.infinity()
        for trace in range(ell):
            if ring.same_point(target, candidate):
                matches.append(trace)
            if trace + 1 < ell:
                candidate = ring.add_points(candidate, frobenius)
        if len(matches) != 1:
            raise ArithmeticError(f"trace modulo {ell} is ambiguous: {matches}")
        return matches[0]
    except _SplitTorsionComponent as split:
        children = ring.split(split.value)
        residues = {_trace_on_component(child, field, ell) for child in children}
        if len(residues) != 1:
            raise ArithmeticError(
                f"trace modulo {ell} disagrees across torsion components: {residues}"
            ) from split
        return residues.pop()


def _trace_mod_prime(a: int, b: int, field: int, ell: int) -> int:
    """Solve piÂ²(P) + [p]P = [t]pi(P) on the ell-torsion ring."""
    if ell == 2:
        f: Polynomial = (b % field, a % field, 0, 1)
        x_to_p = power_mod((0, 1), field, f, field)
        fixed = add(x_to_p, negate((0, 1), field), field)
        return 0 if len(gcd(f, fixed, field)) > 1 else 1
    psi = division_polynomial(ell, a, b, field)
    ring = _TorsionComponent(field, a, b, psi)
    try:
        _polynomial_inverse_mod(
            _polynomial_derivative(ring.polys.modulus, field),
            ring.polys.modulus,
            field,
        )
    except ZeroDivisionError as cause:
        raise ArithmeticError("odd torsion polynomial is not separable") from cause
    try:
        _polynomial_inverse_mod(ring.f, ring.polys.modulus, field)
    except ZeroDivisionError as cause:
        raise ArithmeticError(
            "odd torsion polynomial meets a two-torsion root"
        ) from cause
    return _trace_on_component(ring, field, ell)


def _count_points_with_residues(
    a: int,
    b: int,
    field: int,
    trace_residue: Callable[[int, int, int, int], int],
    progress: Callable[[int, int], None] | None = None,
    elementary_bound: bool = False,
    odd_primes_only: bool = False,
    manual_arithmetic: bool = False,
) -> PointCountCertificate:
    """CRT recovery with either the Hasse or elementary trace interval."""
    if field < 5 or not (
        is_probable_prime(field, manual=True)
        if manual_arithmetic
        else is_probable_prime(field)
    ):
        raise ValueError("field must be a prime of at least 5")
    discriminant = (
        4 * ((a * a) * a) + 27 * (b * b)
        if manual_arithmetic
        else 4 * a**3 + 27 * b**2
    )
    if discriminant % field == 0:
        raise ValueError("singular curve")
    if odd_primes_only:
        root = integer_root(field, 2)
    else:
        root = integer_sqrt_manual(field) if manual_arithmetic else isqrt(field)
    bound = field if elementary_bound else 2 * root + 2
    prefix = select_odd_auxiliaries(field, bound) if odd_primes_only else None
    find_next_prime = next_prime_manual if manual_arithmetic else _next_prime
    modulus = 1
    trace = 0
    prime = 2
    residues: list[tuple[int, int]] = []
    while modulus <= 2 * bound:
        if prefix is not None:
            prime = prefix[len(residues)]
        if prime == field:
            prime = find_next_prime(prime)
            continue
        residue = trace_residue(a, b, field, prime)
        if not 0 <= residue < prime:
            raise ArithmeticError(f"invalid trace residue modulo {prime}: {residue}")
        if progress is not None:
            progress(prime, residue)
        residues.append((prime, residue))
        trace = (
            trace + modulus * ((residue - trace) * inverse(modulus, prime) % prime)
        ) % (modulus * prime)
        modulus *= prime
        if prefix is None:
            prime = find_next_prime(prime)
    # A modulus wider than twice the selected interval gives one trace.
    if trace > bound:
        trace -= modulus
    if abs(trace) > (field if elementary_bound else 2 * root + 1):
        raise ArithmeticError("CRT trace violates the selected bound")
    return PointCountCertificate(
        field, a, b, field + 1 - trace, trace, modulus, tuple(residues)
    )


def count_points_schoof(
    a: int,
    b: int,
    field: int,
    progress: Callable[[int, int], None] | None = None,
    *,
    manual: bool = False,
) -> PointCountCertificate:
    """Recover #E(F_p); manual=True uses proved root and bounded prime loops."""
    return _count_points_with_residues(
        a, b, field, _trace_mod_prime, progress, manual_arithmetic=manual
    )


def count_points_schoof_elementary(
    a: int,
    b: int,
    field: int,
    progress: Callable[[int, int], None] | None = None,
    *,
    manual: bool = False,
) -> PointCountCertificate:
    """Use the Lean-proved elementary interval [-p, p] for CRT stopping."""
    return _count_points_with_residues(
        a, b, field, _trace_mod_prime, progress, elementary_bound=True,
        manual_arithmetic=manual,
    )


def count_points_schoof_odd(
    a: int,
    b: int,
    field: int,
    progress: Callable[[int, int], None] | None = None,
    *,
    manual: bool = False,
) -> PointCountCertificate:
    """Use the manual square root and exact odd-prime prefix of the Lean model."""
    return _count_points_with_residues(
        a, b, field, _trace_mod_prime, progress, odd_primes_only=True,
        manual_arithmetic=manual,
    )
