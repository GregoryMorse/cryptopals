"""The level-three Elkies/Atkin branch of point counting.

The classical modular polynomial is coefficient data, not a call to a
computer-algebra system.  It is used only to read the projective Frobenius
cycle type.  A repeated specialization or exceptional j-invariant is never
treated as an Atkin certificate.  The Elkies residue is obtained separately
from the small rational 3-torsion factor and its Frobenius eigenvalue.

References: Schoof, JTNB 7 (1995), sections 6-8;
Sutherland's classical modular-polynomial database, level 3.
"""

from __future__ import annotations

from functools import cache

from .division_polynomials import (
    Polynomial, add, division_polynomial, gcd, multiply, negate, normalize,
    power_mod,
)
from .number_theory import inverse


# Coefficients (X exponent, Y exponent, integer), with X >= Y.  The opposite
# coefficient is the same.  Keeping the symmetry explicit prevents transcription
# mistakes in the much larger univariate specialization.
_PHI3_HALF = (
    (1, 0, 1855425871872000000000),
    (1, 1, -770845966336000000),
    (2, 0, 452984832000000),
    (2, 1, 8900222976000),
    (2, 2, 2587918086),
    (3, 0, 36864000),
    (3, 1, -1069956),
    (3, 2, 2232),
    (3, 3, -1),
    (4, 0, 1),
)


def classical_phi3_at(j: int, field: int) -> Polynomial:
    """Return Phi_3(j,Y), low-degree coefficient first, in F_p[Y]."""
    result = [0] * 5
    j %= field
    powers = [pow(j, k, field) for k in range(5)]
    for x, y, coefficient in _PHI3_HALF:
        result[y] = (result[y] + coefficient * powers[x]) % field
        if x != y:
            result[x] = (result[x] + coefficient * powers[y]) % field
    return tuple(result)


def curve_j_invariant(a: int, b: int, field: int) -> int:
    numerator = 4 * pow(a, 3, field) % field
    denominator = (numerator + 27 * pow(b, 2, field)) % field
    if denominator == 0:
        raise ValueError("singular curve")
    return 1728 * numerator * inverse(denominator, field) % field


def _factor_degrees_squarefree(monic: Polynomial, field: int) -> tuple[int, ...]:
    """Frobenius-orbit lengths from gcd(Y^(p^k)-Y, f), no root search."""
    degree = len(monic) - 1
    derivative = normalize(
        tuple(i * monic[i] for i in range(1, len(monic))), field
    )
    if len(gcd(monic, derivative, field)) != 1:
        raise ValueError("specialized modular polynomial has repeated roots")
    y = (0, 1)
    iterate = y
    orbit_counts: dict[int, int] = {}
    for k in range(1, degree + 1):
        iterate = power_mod(iterate, field, monic, field)
        fixed = len(gcd(monic, add(iterate, negate(y, field), field), field)) - 1
        accounted = sum(d * count for d, count in orbit_counts.items() if k % d == 0)
        if (fixed - accounted) % k:
            raise ArithmeticError("invalid Frobenius orbit count")
        orbit_counts[k] = (fixed - accounted) // k
    degrees = tuple(d for d, count in orbit_counts.items() for _ in range(count))
    if sum(degrees) != degree:
        raise ArithmeticError("Frobenius orbits do not cover Phi_3")
    return tuple(sorted(degrees))


def _projective_image(matrix: tuple[int, int, int, int], point: tuple[int, int]) -> tuple[int, int]:
    a, b, c, d = matrix
    x, y = point
    x1, y1 = (a * x + b * y) % 3, (c * x + d * y) % 3
    return (1, y1 * inverse(x1, 3) % 3) if x1 else (0, 1)


@cache
def _trace_candidates_for_cycle_type(
    determinant: int, degrees: tuple[int, ...]
) -> frozenset[int]:
    """Enumerate GL_2(F_3) rather than assume an Atkin trace formula."""
    points = ((0, 1), (1, 0), (1, 1), (1, 2))
    candidates: set[int] = set()
    for a in range(3):
        for b in range(3):
            for c in range(3):
                for d in range(3):
                    if (a * d - b * c) % 3 != determinant:
                        continue
                    matrix = (a, b, c, d)
                    remaining = set(points)
                    cycles = []
                    while remaining:
                        current = next(iter(remaining))
                        length = 0
                        while current in remaining:
                            remaining.remove(current)
                            current = _projective_image(matrix, current)
                            length += 1
                        cycles.append(length)
                    if tuple(sorted(cycles)) == degrees:
                        candidates.add((a + d) % 3)
    return frozenset(candidates)


def atkin_trace_candidates_3(a: int, b: int, field: int) -> frozenset[int] | None:
    """Return projective-action trace restrictions, or None if inapplicable.

    A nonspecial j and squarefree Phi_3 are necessary, not an ordinary-curve
    certificate.  Callers must independently establish ordinary reduction
    before using these candidates to decide a point count.
    """
    if field <= 3 or field % 3 == 0:
        raise ValueError("expected prime characteristic greater than 3, distinct from 3")
    j = curve_j_invariant(a, b, field)
    if j in (0, 1728 % field):
        return None
    phi = classical_phi3_at(j, field)
    try:
        degrees = _factor_degrees_squarefree(phi, field)
    except ValueError:
        return None
    candidates = _trace_candidates_for_cycle_type(field % 3, degrees)
    if not candidates:
        raise ArithmeticError("Phi_3 cycle type is incompatible with Frobenius")
    return candidates


def elkies_trace_residue_3(a: int, b: int, field: int) -> int | None:
    """Trace via an F_p-rational 3-isogeny kernel when one exists.

    Frobenius fixes the kernel's x-coordinate and acts on its two nonzero
    points by lambda = +/-1.  The Legendre symbol of y^2 supplies the sign;
    det(Frob) = p then gives t = lambda + p/lambda modulo 3.
    """
    if field <= 3 or field % 3 == 0:
        raise ValueError("expected prime characteristic greater than 3, distinct from 3")
    psi = division_polynomial(3, a, b, field)
    x = (0, 1)
    fixed_x = gcd(
        psi, add(power_mod(x, field, psi, field), negate(x, field), field), field
    )
    if len(fixed_x) == 1:
        return None
    curve_rhs = (b % field, a % field, 0, 1)
    symbol = power_mod(curve_rhs, (field - 1) // 2, fixed_x, field)
    plus = gcd(fixed_x, add(symbol, negate((1,), field), field), field)
    minus = gcd(fixed_x, add(symbol, (1,), field), field)
    if len(plus) == 1 and len(minus) == 1:
        raise ArithmeticError("a rational 3-kernel has no Frobenius sign")
    residues = {
        sign * (1 + field) % 3
        for sign, factor in ((1, plus), (-1, minus)) if len(factor) > 1
    }
    if len(residues) != 1:
        raise ArithmeticError("rational 3-kernels yield conflicting traces")
    return residues.pop()


def count_points_with_level_three_elkies(a: int, b: int, field: int):
    """Use the genuine level-3 Elkies residue, then Schoof for other primes.

    This is a hybrid research checkpoint, not a claim to a complete SEA
    implementation: Atkin candidates are reported separately and do not yet
    replace the Schoof fallback.
    """
    from .schoof import _count_points_with_residues, _trace_mod_prime

    def residue(curve_a: int, curve_b: int, prime: int, ell: int) -> int:
        if ell == 3:
            elkies = elkies_trace_residue_3(curve_a, curve_b, prime)
            if elkies is not None:
                return elkies
        return _trace_mod_prime(curve_a, curve_b, prime, ell)

    return _count_points_with_residues(a, b, field, residue)
