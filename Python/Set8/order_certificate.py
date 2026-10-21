"""Verify a proposed elliptic-curve order using one large-order point.

Schoof computes an order from curve coefficients alone. This complementary
certificate checks a proposed 128-bit order efficiently: Lagrange makes every
point order divide the curve order, while Hasse leaves only one multiple of a
point order wider than the entire admissible interval.
"""

from dataclasses import dataclass
from math import gcd, isqrt, prod

from Python.Set5.arithmetic import is_probable_prime
from Python.Set8.elliptic_curve import Point, WeierstrassCurve
from Python.Set8.number_theory import small_prime_factors


def _rho_factor(value: int) -> int:
    """Bounded deterministic Pollard rho; exhaustion raises, never guesses."""
    if value % 2 == 0:
        return 2
    for constant in range(1, 65):
        slow = fast = 2
        for _ in range(1 << 20):
            slow = (slow * slow + constant) % value
            fast = (fast * fast + constant) % value
            fast = (fast * fast + constant) % value
            factor = gcd(abs(slow - fast), value)
            if factor == 1:
                continue
            if factor != value:
                return factor
            break
    raise RuntimeError("bounded Pollard-rho factorization exhausted")


def factor_order(value: int) -> tuple[int, ...]:
    """Return prime factors with multiplicity; large primality is MR-checked."""
    if value < 2:
        raise ValueError("group order must exceed one")
    output: list[int] = []
    for small in small_prime_factors(value, 1 << 20):
        while value % small == 0:
            output.append(small)
            value //= small

    def split(remainder: int) -> None:
        if remainder == 1:
            return
        if is_probable_prime(remainder):
            output.append(remainder)
            return
        factor = _rho_factor(remainder)
        split(factor)
        split(remainder // factor)

    split(value)
    return tuple(sorted(output))


@dataclass(frozen=True)
class OrderCertificate:
    field: int
    a: int
    b: int
    order: int
    witness: Point
    guaranteed_point_order: int
    hasse_interval_width_bound: int
    prime_factors: tuple[int, ...]


def certify_curve_order(
    curve: WeierstrassCurve, proposed_order: int, *, candidate_limit: int = 1000
) -> OrderCertificate:
    """Find a point whose certified order makes Hasse's order unique."""
    if proposed_order < 2 or candidate_limit < 1:
        raise ValueError("invalid certificate search bounds")
    prime = curve.prime
    if not is_probable_prime(prime):
        raise ValueError("field must be prime")
    if (4 * curve.a**3 + 27 * curve.b**2) % prime == 0:
        raise ValueError("singular curve")
    trace = prime + 1 - proposed_order
    if abs(trace) > 2 * isqrt(prime) + 1:
        raise ValueError("proposed order violates the Hasse bound")
    factors = factor_order(proposed_order)
    if prod(factors) != proposed_order:
        raise ArithmeticError("incomplete proposed-order factorization")
    width = 4 * isqrt(prime) + 4
    unique = sorted(set(factors))
    for x in range(2, 2 + candidate_limit):
        witness = curve.point_from_x(x)
        if witness is None:
            continue
        if curve.scale(witness, proposed_order) is not None:
            continue
        guaranteed = 1
        for factor in unique:
            if curve.scale(witness, proposed_order // factor) is not None:
                power = factor
                while proposed_order % (power * factor) == 0:
                    power *= factor
                guaranteed *= power
        if guaranteed > width:
            return OrderCertificate(
                prime, curve.a, curve.b, proposed_order, witness,
                guaranteed, width, factors,
            )
    raise RuntimeError("no Hasse-width-spanning point found within search bound")
