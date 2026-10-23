"""One generic eta proposal over a field or the complete eta-fiber quotient.

Quotient division uses the manual, certificate-checked Euclidean inverse.
It therefore succeeds only when its divisor is nonzero at every fiber root.
The field and quotient programs share every arithmetic/derivative step.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Generic, TypeVar

from .division_polynomials import Polynomial
from .eta_modular import EtaModularRelation
from .number_theory import inverse, pow_mod_manual
from .schoof import _PolynomialQuotient, _polynomial_inverse_mod

T = TypeVar("T")


@dataclass(frozen=True)
class Arithmetic(Generic[T]):
    coefficients: tuple[tuple[int, ...], ...]
    constant: Callable[[int], T]
    add: Callable[[T, T], T]
    sub: Callable[[T, T], T]
    mul: Callable[[T, T], T]
    div: Callable[[T, T], T]
    neg: Callable[[T], T]
    power: Callable[[T, int], T]

    def partial(self, x: T, y: T, dx: int, dy: int) -> T:
        result = self.constant(0)
        for i, row in enumerate(self.coefficients):
            if i < dx:
                continue
            for j, coefficient in enumerate(row):
                if j < dy or not coefficient:
                    continue
                for k in range(dx):
                    coefficient *= i - k
                for k in range(dy):
                    coefficient *= j - k
                term = self.mul(self.power(x, i - dx), self.power(y, j - dy))
                result = self.add(result, self.mul(self.constant(coefficient), term))
        return result


def generic_proposal(
    ops: Arithmetic[T], ell: int, s: int, a: T, b: T, g: T,
) -> tuple[T, T, T]:
    """The source's exact generic fourth/signed-sixth/coordinate-sum chain."""
    c, add, sub, mul, div, neg, power, partial = (
        ops.constant, ops.add, ops.sub, ops.mul, ops.div,
        ops.neg, ops.power, ops.partial,
    )
    e4, e6 = div(neg(a), c(3)), div(neg(b), c(2))
    delta = div(sub(power(e4, 3), power(e6, 2)), c(1728))
    j = div(power(e4, 3), delta)
    eg, ej, exy = partial(g, j, 1, 0), partial(g, j, 0, 1), partial(g, j, 1, 1)
    dg, dj = mul(g, eg), mul(j, ej)
    delta_l = div(mul(delta, power(g, 12 // s)), power(c(ell), 12))
    e2 = div(mul(mul(neg(c(12)), e6), dj), mul(mul(c(s), e4), dg))
    g_dot = mul(mul(div(neg(c(s)), c(12)), e2), g)
    j_dot = div(mul(mul(neg(e4), e4), e6), delta)
    e0 = div(e6, mul(e4, e2))
    dg_dot = add(mul(g_dot, eg), mul(g, add(
        mul(g_dot, partial(g, j, 2, 0)), mul(j_dot, exy),
    )))
    dj_dot = add(mul(j_dot, ej), mul(j, add(
        mul(j_dot, partial(g, j, 0, 2)), mul(g_dot, exy),
    )))
    e0_dot = div(sub(div(mul(neg(c(s)), dg_dot), c(12)), mul(e0, dj_dot)), dj)
    e4_l = div(add(sub(e4, mul(e2, sub(add(
        div(mul(c(12), e0_dot), e0), div(mul(mul(c(6), e4), e4), e6),
    ), div(mul(c(4), e6), e4)))), mul(e2, e2)), mul(c(ell), c(ell)))
    j_l = div(power(e4_l, 3), delta_l)
    f = div(power(c(ell), s), g)
    f_dot = div(mul(mul(c(s), e2), f), c(12))
    j_l_dot = div(mul(neg(f_dot), partial(f, j_l, 1, 0)), mul(c(ell), partial(f, j_l, 0, 1)))
    e6_l = div(mul(neg(e4_l), j_l_dot), j_l)
    return (
        mul(mul(neg(c(3)), power(c(ell), 4)), e4_l),
        mul(mul(neg(c(2)), power(c(ell), 6)), e6_l),
        div(mul(neg(c(ell)), e2), c(2)),
    )


def field_arithmetic(relation: EtaModularRelation, p: int) -> Arithmetic[int]:
    return Arithmetic(
        relation.coefficients, lambda n: n % p,
        lambda a, b: (a + b) % p, lambda a, b: (a - b) % p,
        lambda a, b: a * b % p, lambda a, b: a * inverse(b, p) % p,
        lambda a: -a % p, lambda a, n: pow_mod_manual(a, n, p),
    )


def quotient_arithmetic(
    relation: EtaModularRelation, p: int, fiber: Polynomial,
) -> Arithmetic[Polynomial]:
    quotient = _PolynomialQuotient(p, fiber)
    return Arithmetic(
        relation.coefficients, lambda n: quotient.reduce((n,)), quotient.add,
        lambda a, b: quotient.add(a, quotient.neg(b)), quotient.mul,
        lambda a, b: quotient.mul(a, _polynomial_inverse_mod(b, quotient.modulus, p)),
        quotient.neg, quotient.power,
    )


def all_roots_guarded(relation: EtaModularRelation, j: int, p: int) -> bool:
    """Accept only the whole-fiber inverse domain proved for fast Atkin.

    No factorization or Schoof observation is used. A nonunit at any root
    rejects the fiber so the counting controller can use exact fallback.
    """
    if p <= max(7, relation.ell) or j % p in (0, 1728 % p):
        return False
    fiber = relation.specialize(j, p)
    if len(fiber) != relation.ell + 2 or fiber[-1] != 1:
        return False
    ops = quotient_arithmetic(relation, p, fiber)
    try:
        scale = j * inverse(j - 1728, p) % p
        generic_proposal(
            ops, relation.ell, relation.s,
            ops.constant(-3 * scale), ops.constant(-2 * scale), (0, 1),
        )
    except (ZeroDivisionError, ValueError):
        return False
    return True
