"""Exact finite-series evidence for both eta-relation coefficient routes."""

import pytest

from Python.Set8.eta_modular import (
    _eta_unit,
    _j_unit,
    _SeriesRing,
    eta_modular_relation,
)
from Python.Set8.sea_small_prime import classical_phi3_at


@pytest.mark.parametrize("ell", (3, 5, 7, 11, 13, 17, 19))
@pytest.mark.parametrize("p", (101, 1009, 233970423115425145524320034830162017933))
def test_field_construction_matches_exact_integer_reduction(ell, p):
    integer = eta_modular_relation(ell)
    field = eta_modular_relation(ell, modulus=p)
    assert len(integer.coefficients) == ell + 2
    assert integer.coefficients[-1] == (1,)
    expected = []
    for row in integer.coefficients:
        reduced = [c % p for c in row]
        while reduced and not reduced[-1]:
            reduced.pop()
        expected.append(tuple(reduced))
    assert field.coefficients == tuple(expected)
    assert field.specialize(1728, p) == integer.specialize(1728, p)
    for j in (0, 1728, p - 1):
        for relation in (integer, field):
            specialized = relation.specialize(j, p)
            assert len(specialized) == ell + 2
            assert specialized[-1] == 1


@pytest.mark.parametrize("ell", (3, 5, 7, 11, 13, 17, 19))
@pytest.mark.parametrize(
    "modulus", (None, 101, 1009, 233970423115425145524320034830162017933)
)
def test_polynomial_newton_matches_weighted_series_newton(ell, modulus):
    series = eta_modular_relation(ell, modulus=modulus)
    polynomial = eta_modular_relation(ell, modulus=modulus, newton_order="polynomial")
    assert polynomial == series


@pytest.mark.parametrize("ell", (3, 5, 7, 11, 13, 17, 19))
def test_extra_precision_does_not_change_the_relation(ell):
    short = eta_modular_relation(ell, verification_terms=0)
    long = eta_modular_relation(ell, verification_terms=6)
    assert short.coefficients == long.coefficients
    assert long.checked_positive_terms == 7


@pytest.mark.parametrize("newton_order", ("series", "polynomial"))
def test_level_three_eta_relation_is_not_classical_phi_three(newton_order):
    assert eta_modular_relation(3, newton_order=newton_order).coefficients == (
        (729,),
        (756, -1),
        (270,),
        (36,),
        (1,),
    )  # (X+27)(X+3)^3 - Y*X, degree four in X and one in Y.


@pytest.mark.parametrize("p", (101, 1009, 233970423115425145524320034830162017933))
@pytest.mark.parametrize("h", (1, 2, 3, 27, 243))
def test_level_three_eta_parameter_maps_to_classical_isogeny_pair(p, h):
    """Independent eta and classical-Phi3 paths agree after reduction."""
    source_j = (h + 27) * (h + 3) ** 3 * pow(h, -1, p) % p
    quotient_j = (h + 27) * (h + 243) ** 3 * pow(h, -3, p) % p
    eta = eta_modular_relation(3)
    eta_value = sum(c * pow(h, k, p) for k, c in enumerate(eta.specialize(source_j, p)))
    assert eta_value % p == 0
    phi = classical_phi3_at(source_j, p)
    assert sum(c * pow(quotient_j, k, p) for k, c in enumerate(phi)) % p == 0


def _convolution(left, right, n, p):
    return [sum(left[i] * right[k - i] for i in range(k + 1)) % p for k in range(n)]


@pytest.mark.parametrize("modulus", (None, 1009))
@pytest.mark.parametrize("precision", (1, 2, 7, 20))
def test_manual_unit_inverse_has_exact_prefix(modulus, precision):
    unit = [1, -3, 5, 0, -7, 11, 2]
    ring = _SeriesRing(modulus)
    inverse = ring.inverse_unit(unit[:precision], precision)
    assert inverse == ring.inverse_unit(unit, 20)[:precision]
    for degree in range(precision):
        coefficient = sum(
            unit[index] * inverse[degree - index]
            for index in range(min(degree + 1, len(unit)))
        )
        assert ring.reduce(coefficient) == (1 if degree == 0 else 0)


def _product_eta(n, p):
    # Independent Euler product, not the production pentagonal formula.
    result = [1] + [0] * (n - 1)
    for d in range(1, n):
        for k in range(n - 1, d - 1, -1):
            result[k] = (result[k] - result[k - d]) % p
    return result


@pytest.mark.parametrize("n", (2, 13, 80, 200))
def test_pentagonal_eta_matches_independent_product(n):
    assert [c % 1009 for c in _eta_unit(n)] == _product_eta(n, 1009)


@pytest.mark.parametrize("ell", (3, 5, 7, 11, 13, 17, 19))
@pytest.mark.parametrize("newton_order", ("series", "polynomial"))
def test_relation_on_independent_larger_laurent_expansions(ell, newton_order):
    """Evaluate G(f(q), j(q^ell)) beyond the generator's extraction window."""
    p = 1009
    relation = eta_modular_relation(ell, modulus=p, newton_order=newton_order)
    shift = relation.pole_order * (ell + 1)
    n = shift + 3 * ell + 1
    eta = _product_eta(n, p)
    eta_l = [eta[k // ell] if k % ell == 0 else 0 for k in range(n)]
    # Independent formal division, multiplying the denominator back at each step.
    quotient = [0] * n
    for k in range(n):
        quotient[k] = (
            eta[k] - sum(eta_l[i] * quotient[k - i] for i in range(1, k + 1))
        ) % p
    unit = [1] + [0] * (n - 1)
    for _ in range(2 * relation.s):
        unit = _convolution(unit, quotient, n, p)
    # j here uses a separately checked initial expansion and a longer precision.
    j = _j_unit(_SeriesRing(p), n)
    assert j[:5] == [c % p for c in (1, 744, 196884, 21493760, 864299970)]
    j_l = [j[k // ell] if k % ell == 0 else 0 for k in range(n)]
    xp = [[1] + [0] * (n - 1)]
    yp = [xp[0]]
    for _ in range(ell + 1):
        xp.append(_convolution(xp[-1], unit, n, p))
    for _ in range(relation.pole_order):
        yp.append(_convolution(yp[-1], j_l, n, p))
    result = [0] * n
    for x, row in enumerate(relation.coefficients):
        for y, coefficient in enumerate(row):
            if not coefficient:
                continue
            offset = shift - relation.pole_order * x - ell * y
            assert offset >= 0
            term = _convolution(xp[x], yp[y], n, p)
            for k in range(n - offset):
                result[k + offset] = (result[k + offset] + coefficient * term[k]) % p
    assert result == [0] * n


@pytest.mark.parametrize("ell", (-1, 0, 1, 2, 4, 9, 15, 25))
def test_invalid_levels_are_rejected(ell):
    with pytest.raises(ValueError, match="odd prime"):
        eta_modular_relation(ell)


@pytest.mark.parametrize("modulus", (0, 1, 2, 3, 4, 9, 15, 21))
@pytest.mark.parametrize("newton_order", ("series", "polynomial"))
def test_nonunit_newton_denominators_are_rejected(modulus, newton_order):
    with pytest.raises((ValueError, ArithmeticError)):
        eta_modular_relation(7, modulus=modulus, newton_order=newton_order)


def test_invalid_precision_and_coefficient_field_change_are_rejected():
    with pytest.raises(ValueError, match="nonnegative"):
        eta_modular_relation(3, verification_terms=-1)
    with pytest.raises(ValueError, match="coefficient field"):
        eta_modular_relation(3, modulus=101).specialize(42, 103)
    with pytest.raises(ValueError, match="newton_order"):
        eta_modular_relation(3, newton_order="invalid")
