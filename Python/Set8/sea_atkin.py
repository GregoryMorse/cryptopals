"""General Atkin restrictions with complete signed trace candidate sets.

Schoof (1995), section 6. The modular interpretation requires an ordinary
curve with nonspecial j; a squarefree eta specialization alone does NOT
prove ordinary reduction. A counting controller must establish that premise
independently, for example from a previously proved nonzero trace residue.
"""

from __future__ import annotations

from dataclasses import dataclass

from .division_polynomials import Polynomial, add, gcd, negate, normalize
from .eta_modular import eta_modular_relation
from .number_theory import inverse
from .prime_field import legendre_manual
from .schoof import _PolynomialQuotient
from .schoof_primes import trial_prime
from .sea_proposal import all_roots_guarded

Matrix = tuple[int, int, int, int]


def _matrix_multiply(left: Matrix, right: Matrix, ell: int) -> Matrix:
    a, b, c, d = left
    e, f, g, h = right
    return (
        (a * e + b * g) % ell,
        (a * f + b * h) % ell,
        (c * e + d * g) % ell,
        (c * f + d * h) % ell,
    )


def _matrix_power(value: Matrix, exponent: int, ell: int) -> Matrix:
    result = (1, 0, 0, 1)
    while exponent:
        if exponent & 1:
            result = _matrix_multiply(result, value, ell)
        exponent >>= 1
        if exponent:
            value = _matrix_multiply(value, value, ell)
    return result


def _is_scalar(value: Matrix) -> bool:
    a, b, c, d = value
    return b == c == 0 and a == d and a != 0


def _prime_divisors(value: int) -> tuple[int, ...]:
    factors, divisor = [], 2
    while divisor * divisor <= value:
        if value % divisor == 0:
            factors.append(divisor)
            while value % divisor == 0:
                value //= divisor
        divisor += 1
    if value > 1:
        factors.append(value)
    return tuple(factors)


def atkin_candidates_from_projective_order(
    ell: int, determinant: int, order: int
) -> tuple[int, ...]:
    """All irreducible traces whose companion matrix has exact PGL order r.

    This avoids a heuristic generator search in F_(ell^2). Every irreducible
    2x2 characteristic polynomial has a companion representative; similarity
    preserves projective order. Both signs of the trace are retained.
    """
    if ell < 3 or not trial_prime(ell) or determinant % ell == 0:
        raise ValueError("expected an odd prime and nonzero determinant")
    if order < 2 or (ell + 1) % order:
        raise ValueError("Atkin projective order must divide ell+1 and exceed one")
    determinant %= ell
    divisors = _prime_divisors(order)
    result = []
    for trace in range(ell):
        if legendre_manual(trace * trace - 4 * determinant, ell) != -1:
            continue
        companion = (0, -determinant % ell, 1, trace)
        if not _is_scalar(_matrix_power(companion, order, ell)):
            continue
        if any(_is_scalar(_matrix_power(companion, order // q, ell)) for q in divisors):
            continue
        result.append(trace)
    return tuple(result)


def _compose(quotient: _PolynomialQuotient, polynomial: Polynomial, value: Polynomial):
    result = ()
    for coefficient in reversed(polynomial):
        result = quotient.add(quotient.mul(result, value), (coefficient,))
    return result


def equal_factor_degree(monic: Polynomial, p: int, ell: int) -> int | None:
    """Check that all squarefree degree-(ell+1) factors have the same degree r.

    Frobenius composition is cached by binary powers. Proper-suborder gcd
    checks ensure this is an equal-degree certificate, not just the least
    common multiple of possibly different factor degrees.
    """
    if len(monic) != ell + 2 or monic[-1] != 1:
        return None
    derivative = normalize(tuple(i * monic[i] for i in range(1, len(monic))), p)
    if len(gcd(monic, derivative, p)) != 1:
        return None
    quotient = _PolynomialQuotient(p, monic)
    x = (0, 1)
    powers = [quotient.power(x, p)]
    if len(gcd(monic, add(powers[0], negate(x, p), p), p)) != 1:
        return None

    def frobenius(iterations):
        result, bit = x, 0
        while iterations:
            if bit == len(powers):
                powers.append(_compose(quotient, powers[-1], powers[-1]))
            if iterations & 1:
                result = _compose(quotient, result, powers[bit])
            bit += 1
            iterations >>= 1
        return result

    for order in range(2, ell + 2):
        if (ell + 1) % order or frobenius(order) != x:
            continue
        for divisor in _prime_divisors(order):
            fixed = gcd(monic, add(frobenius(order // divisor), negate(x, p), p), p)
            if len(fixed) != 1:
                return None
        return order
    return None


@dataclass(frozen=True)
class AtkinRestriction:
    ell: int
    projective_order: int
    candidates: tuple[int, ...]


def atkin_restriction(
    a: int, b: int, p: int, ell: int, *, integer_relation: bool = False
) -> AtkinRestriction | None:
    """Return an Atkin restriction conditional on ordinary reduction.

    This function does not certify that hypothesis. Unsupported/repeated or
    special modular fibers return None for deterministic Schoof fallback.
    """
    if p <= 3 or ell < 3 or not trial_prime(ell) or p % ell == 0:
        raise ValueError(
            "expected an odd auxiliary prime distinct from the characteristic"
        )
    denominator = (4 * a**3 + 27 * b * b) % p
    if not denominator:
        raise ValueError("singular curve")
    j = 1728 * 4 * a**3 * inverse(denominator, p) % p
    if j in (0, 1728 % p):
        return None
    try:
        relation = eta_modular_relation(ell, modulus=None if integer_relation else p)
    except ValueError:
        return None
    order = equal_factor_degree(relation.specialize(j, p), p, ell)
    if order is None or not all_roots_guarded(relation, j, p):
        return None
    candidates = atkin_candidates_from_projective_order(ell, p, order)
    return AtkinRestriction(ell, order, candidates) if candidates else None
