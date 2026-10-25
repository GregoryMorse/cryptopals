"""Binary prefixes using complete reduced Jacobian formulas.

Group semantics require an odd prime and valid curve points. The guards
enforce the integer widths and canonical coordinates of the proved route.
"""

from .jacobian_batch import AffinePoint, JacobianPoint, add_fixed, double

INFINITY = JacobianPoint()


def binary_prefix(
    base: AffinePoint,
    scalar: int,
    width: int,
    prime: int,
    a: int,
    *,
    start: JacobianPoint = INFINITY,
) -> JacobianPoint:
    """Return 2**width times the start plus scalar times the fixed base."""
    if prime <= 2 or width < 0 or not 0 <= scalar < 1 << width:
        raise ValueError("the field and scalar width must be positive and valid")
    if any(not 0 <= value < prime for value in (start.x, start.y, start.z)):
        raise ValueError("start coordinates must be canonical")
    if base is not None and any(not 0 <= value < prime for value in base):
        raise ValueError("base coordinates must be canonical")
    current = start
    for position in range(width - 1, -1, -1):
        current = double(current, prime, a)
        if scalar >> position & 1:
            current = add_fixed(current, base, prime, a)
    return current
