"""Generate the legacy SEA eta-quotient modular relation by exact series.

For an odd prime ell, s = 12/gcd(12, ell-1), v = s*(ell-1)/12 and
f(q) = q**(-v) * product((1-q**n)/(1-q**(ell*n)))**(2*s).
The convention is G_ell(f(q), j(q**ell)) = 0, NOT Phi_ell(j(q), j(q**ell)).

Both integer and finite-field routes perform the same norm/power-sum/Newton
construction. No coefficient table or computer-algebra library is used.
The returned relation passes an exact finite-series residual check. Its
global modular-function interpretation/pole bound is a separate proof
obligation; a finite check alone must not certify an isogeny kernel.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from .number_theory import inverse
from .schoof_primes import trial_prime


class _SeriesRing:
    """Low-first coefficients modulo q**precision, over Z or Z/modulus."""

    def __init__(self, modulus: int | None = None):
        if modulus is not None and modulus < 2:
            raise ValueError("modulus must be at least two")
        self.modulus = modulus

    def reduce(self, value: int) -> int:
        return value if self.modulus is None else value % self.modulus

    def multiply(self, left: list[int], right: list[int], precision: int) -> list[int]:
        result = [0] * precision
        for i, a in enumerate(left[:precision]):
            if a:
                for j, b in enumerate(right[: precision - i]):
                    if b:
                        result[i + j] += a * b
        return [self.reduce(value) for value in result]

    def power(self, value: list[int], exponent: int, precision: int) -> list[int]:
        result = [1] + [0] * (precision - 1)
        while exponent:
            if exponent & 1:
                result = self.multiply(result, value, precision)
            exponent >>= 1
            if exponent:
                value = self.multiply(value, value, precision)
        return result

    def inverse_unit(self, value: list[int], precision: int) -> list[int]:
        if not value or value[0] != 1:
            raise ValueError("expected a power series with constant coefficient one")
        result = [1] + [0] * (precision - 1)
        for n in range(1, precision):
            result[n] = self.reduce(
                -sum(value[i] * result[n - i] for i in range(1, min(n + 1, len(value))))
            )
        return result

    def divide(self, value: int, divisor: int) -> int:
        if self.modulus is not None:
            return value * inverse(divisor, self.modulus) % self.modulus
        quotient, remainder = divmod(value, divisor)
        if remainder:
            raise ArithmeticError("Newton coefficient division is not exact")
        return quotient


def _eta_unit(precision: int) -> list[int]:
    """Euler's pentagonal expansion of product(1-q**n), no transcendental calls."""
    result = [0] * precision
    result[0] = 1
    k = 1
    while k * (3 * k - 1) // 2 < precision:
        for exponent in (k * (3 * k - 1) // 2, k * (3 * k + 1) // 2):
            if exponent < precision:
                result[exponent] = -1 if k & 1 else 1
        k += 1
    return result


def _substitute(value: list[int], degree: int, precision: int) -> list[int]:
    return [value[n // degree] if n % degree == 0 else 0 for n in range(precision)]


def _j_unit(ring: _SeriesRing, precision: int) -> list[int]:
    """Return q*j(q) = E4(q)**3 / product(1-q**n)**24."""
    e4 = [1] + [0] * (precision - 1)
    for divisor in range(1, precision):
        for n in range(divisor, precision, divisor):
            e4[n] += 240 * divisor**3
    eta24 = ring.power(_eta_unit(precision), 24, precision)
    return ring.multiply(
        ring.power(e4, 3, precision), ring.inverse_unit(eta24, precision), precision
    )


@dataclass(frozen=True)
class EtaModularRelation:
    ell: int
    s: int
    pole_order: int
    # coefficients[x][y] multiplies X**x * Y**y. Canonical low-first arrays.
    coefficients: tuple[tuple[int, ...], ...]
    modulus: int | None
    checked_positive_terms: int

    def specialize(self, j: int, modulus: int) -> tuple[int, ...]:
        """Specialize Y=j, preserving the degree ell+1 in X."""
        if modulus < 2:
            raise ValueError("modulus must be at least two")
        if self.modulus is not None and self.modulus != modulus:
            raise ValueError(
                "cannot change the coefficient field of a reduced relation"
            )
        result = []
        for row in self.coefficients:
            value = 0
            for coefficient in reversed(row):
                value = (value * j + coefficient) % modulus
            result.append(value)
        return tuple(result)


def _extract_j_rows(
    ring: _SeriesRing,
    series: list[list[int]],
    weights: list[int],
    j_powers: list[list[int]],
    precision: int,
) -> list[list[int]]:
    """Recover each j-polynomial and check every retained residual cell."""
    rows = []
    for i, coefficient in enumerate(series):
        residual = coefficient.copy()
        row = [0] * (weights[i] + 1)
        for degree in range(weights[i], -1, -1):
            shift = weights[i] - degree
            value = residual[shift]
            row[degree] = value
            for k in range(precision - shift):
                residual[k + shift] = ring.reduce(
                    residual[k + shift] - value * j_powers[degree][k]
                )
        if any(residual):
            raise ArithmeticError("eta relation has a nonzero finite-series residual")
        rows.append(row)
    return rows


def eta_modular_relation(
    ell: int,
    *,
    modulus: int | None = None,
    verification_terms: int = 2,
    newton_order: Literal["series", "polynomial"] = "series",
) -> EtaModularRelation:
    """Construct G_ell(X,Y), monic of X-degree ell+1, by manual arithmetic.

    The finite-field route requires all Newton denominators 1..ell+1 to
    be units (in particular, prime characteristic greater than ell+1).
    precision=v+2+verification_terms is carried with the pole bound
    floor(i*v/ell) at Newton stage i; products shift by the difference of
    the bounds, so unavailable high coefficients never enter a known one.

    ``series`` performs Newton recovery before j extraction. ``polynomial``
    first extracts each power sum's integer j-polynomial, then performs
    ordinary polynomial Newton recovery, matching the universal Lean norm.
    Both orders check all retained extraction residuals.
    """
    if ell < 3 or not trial_prime(ell):
        raise ValueError("ell must be an odd prime")
    if verification_terms < 0:
        raise ValueError("verification_terms must be nonnegative")
    if newton_order not in ("series", "polynomial"):
        raise ValueError("newton_order must be 'series' or 'polynomial'")
    ring = _SeriesRing(modulus)
    # Validate every denominator before allocating series or doing expensive work.
    for divisor in range(1, ell + 2):
        ring.divide(0, divisor)
    s = next(value for value in range(1, 13) if value * (ell - 1) % 12 == 0)
    v = s * (ell - 1) // 12
    precision = v + 2 + verification_terms
    expanded = ell * precision
    eta = _eta_unit(expanded)
    quotient = ring.multiply(
        eta, ring.inverse_unit(_substitute(eta, ell, expanded), expanded), expanded
    )
    unit = ring.power(quotient, 2 * s, expanded)
    reciprocal = ring.inverse_unit(unit[:precision], precision)
    # Newton weight w_i=floor(i*v/ell) is superadditive. Arrays denote q^-w_i.
    weights = [i * v // ell for i in range(ell + 2)]
    f_power = [1] + [0] * (expanded - 1)
    reciprocal_power = [1] + [0] * (precision - 1)
    sums = [[ell + 1] + [0] * (precision - 1)]
    for i in range(1, ell + 2):
        f_power = ring.multiply(f_power, unit, expanded)
        reciprocal_power = ring.multiply(reciprocal_power, reciprocal, precision)
        row = [0] * precision
        weight = weights[i]
        # ell*(n-weight)+i*v = ell*n+(i*v mod ell), always in [0, expanded).
        source_remainder = (i * v) % ell
        exceptional = ring.power([ell], s * i, 1)[0]
        for n in range(precision):
            exponent = n - weight
            source = ell * n + source_remainder
            row[n] += ell * f_power[source]
            if exponent >= i * v:
                row[n] += exceptional * reciprocal_power[exponent - i * v]
            row[n] = ring.reduce(row[n])
        sums.append(row)
    j_unit = _j_unit(ring, precision)
    j_powers = [ring.power(j_unit, d, precision) for d in range(v + 1)]
    if newton_order == "polynomial":
        power_sums = _extract_j_rows(ring, sums, weights, j_powers, precision)
        rows = [[1]]
        for i in range(1, ell + 2):
            total = [0] * (weights[i] + 1)
            for j in range(1, i + 1):
                product = ring.multiply(power_sums[j], rows[i - j], len(total))
                for k, value in enumerate(product):
                    total[k] += value
            rows.append([ring.divide(-value, i) for value in total])
    else:
        newton = [[1] + [0] * (precision - 1)]
        for i in range(1, ell + 2):
            total = [0] * precision
            for j in range(1, i + 1):
                shift = weights[i] - weights[j] - weights[i - j]
                product = ring.multiply(sums[j], newton[i - j], precision - shift)
                for k, value in enumerate(product):
                    total[k + shift] += value
            newton.append([ring.divide(-value, i) for value in total])
        rows = _extract_j_rows(ring, newton, weights, j_powers, precision)
    canonical = []
    for row in rows:
        while row and row[-1] == 0:
            row.pop()
        canonical.append(tuple(row))
    return EtaModularRelation(
        ell, s, v, tuple(reversed(canonical)), modulus, precision - v - 1
    )
