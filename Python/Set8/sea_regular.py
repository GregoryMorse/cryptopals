"""Regular, signed eta targets by exact forward differentiation.

The canonical source has E4 = E6 = j/(j-1728). Its derivative sends
j to -j and g to -s*h*g/12. Differentiating the regular fourth target
recovers the signed sixth target, including when the j partial is zero.
No square root, target-j inverse, dual partial or numerical derivative
enters this route. The original proposal remains an independent reference.
"""

from __future__ import annotations

from .eta_modular import EtaModularRelation
from .number_theory import inverse
from .sea_proposal import Arithmetic, T, field_arithmetic


def _difference(ops: Arithmetic[T], s: int, g: T, j: T) -> T:
    c, mul, div = ops.constant, ops.mul, ops.div
    four = div(j, ops.sub(j, c(1728)))
    dg, dj = mul(g, ops.partial(g, j, 1, 0)), mul(j, ops.partial(g, j, 0, 1))
    return div(mul(mul(c(-12), four), dj), mul(mul(c(s), four), dg))


def _fourth(ops: Arithmetic[T], ell: int, s: int, g: T, j: T) -> T:
    c, add, sub, mul, div, neg, power, partial = (
        ops.constant, ops.add, ops.sub, ops.mul, ops.div,
        ops.neg, ops.power, ops.partial,
    )
    four = div(j, sub(j, c(1728)))
    eg, ej, exy = partial(g, j, 1, 0), partial(g, j, 0, 1), partial(g, j, 1, 1)
    dg, dj = mul(g, eg), mul(j, ej)
    h = _difference(ops, s, g, j)
    g_dot, j_dot = mul(mul(div(c(-s), c(12)), h), g), neg(j)
    dg_dot = add(mul(g_dot, eg), mul(g, add(
        mul(g_dot, partial(g, j, 2, 0)), mul(j_dot, exy),
    )))
    dj_dot = add(mul(j_dot, ej), mul(j, add(
        mul(j_dot, partial(g, j, 0, 2)), mul(g_dot, exy),
    )))
    serre = mul(div(c(-12), c(s)), add(
        div(mul(add(div(neg(four), c(2)),
                    div(power(four, 2), mul(c(3), power(four, 2)))), dj), dg),
        div(mul(div(four, four), sub(mul(dj_dot, dg), mul(dj, dg_dot))), power(dg, 2)),
    ))
    return div(add(add(four, power(h, 2)), mul(c(12), serre)), power(c(ell), 2))


def _jets(base: Arithmetic[T]) -> Arithmetic[tuple[T, T]]:
    """Exact value/tangent arithmetic; division checks the original divisor."""
    c, add, sub, mul, div, neg, power = (
        base.constant, base.add, base.sub, base.mul, base.div, base.neg, base.power,
    )

    def product(a, b):
        return mul(a[0], b[0]), add(mul(a[1], b[0]), mul(a[0], b[1]))

    def quotient(a, b):
        value = div(a[0], b[0])
        return value, div(sub(a[1], mul(value, b[1])), b[0])

    def exponent(a, n):
        return power(a[0], n), (
            mul(mul(c(n), power(a[0], n - 1)), a[1]) if n else c(0)
        )

    return Arithmetic(
        base.coefficients, lambda n: (c(n), c(0)),
        lambda a, b: (add(a[0], b[0]), add(a[1], b[1])),
        lambda a, b: (sub(a[0], b[0]), sub(a[1], b[1])),
        product, quotient, lambda a: (neg(a[0]), neg(a[1])), exponent,
    )


def regular_proposal(
    a: int, b: int, p: int, relation: EtaModularRelation, g: int,
) -> tuple[int, int, int]:
    """Return the original source's signed target and coordinate sum.

    The caller supplies a prime characteristic and an actual eta root.
    Nonunits reject through the manual inverse routine, allowing exact
    Schoof fallback. Nonsquare coordinate scales require no root choice.
    """
    ops = field_arithmetic(relation, p)
    c, mul, div, power = ops.constant, ops.mul, ops.div, ops.power
    ell, s = relation.ell, relation.s
    a, b, g = a % p, b % p, g % p
    q = div(mul(c(2), a), mul(c(3), b))
    if not q:
        raise ValueError("the regular eta route requires a nonspecial source")
    j = div(mul(c(6912), power(a, 3)),
            ops.add(mul(c(4), power(a, 3)), mul(c(27), power(b, 2))))
    h = _difference(ops, s, g, j)
    g_dot = mul(mul(div(c(-s), c(12)), h), g)
    four, four_dot = _fourth(_jets(ops), ell, s, (g, g_dot), (j, ops.neg(j)))
    t = div(j, ops.sub(j, c(1728)))
    six = div(ops.sub(mul(ops.sub(ops.sub(mul(c(3), t), c(2)), h), four),
                           mul(c(3), four_dot)), c(ell))
    q_inv = inverse(q, p)
    return (
        mul(mul(mul(c(-3), power(c(ell), 4)), four), power(q_inv, 2)),
        mul(mul(mul(c(-2), power(c(ell), 6)), six), power(q_inv, 3)),
        mul(div(mul(c(-ell), h), c(2)), q_inv),
    )
