"""General Elkies construction, exceptional inputs, signs and hostile kernels."""

from itertools import product
from random import Random

import pytest

import Python.Set8.sea_elkies as sea_elkies
from Python.Set8.division_polynomials import gcd, multiply
from Python.Set8.elliptic_curve import FIELD, tonelli_shanks
from Python.Set8.eta_modular import EtaModularRelation, eta_modular_relation
from Python.Set8.prime_field import legendre_manual, square_root_manual
from Python.Set8.sea_elkies import (
    _partial,
    _weierstrass_coefficients,
    _weierstrass_coefficients_from_ode,
    checked_kernel_eigenvalue,
    elkies_trace_residue,
    kernel_divides_division_polynomial,
    kernel_from_isogenous_curve,
    velu_target_from_kernel,
)


def test_velu_target_uses_newton_sums_without_factoring():
    p, a, b = 101, 2, 3
    roots = (2, 5, 7)
    kernel = (1,)
    for root in roots:
        kernel = multiply(kernel, (-root, 1), p)
    s1 = sum(roots)
    s2 = sum(root * root for root in roots)
    s3 = sum(root**3 for root in roots)
    expected = (
        (a - 5 * (6 * s2 + 2 * a * len(roots))) % p,
        (b - 7 * (10 * s3 + 6 * a * s1 + 4 * b * len(roots))) % p,
        s1 % p,
    )
    assert velu_target_from_kernel(a, b, kernel, p) == expected
    with pytest.raises(ValueError):
        velu_target_from_kernel(a, b, kernel[:-1], p)


@pytest.mark.parametrize("p", (101, 1009, FIELD))
def test_independent_weierstrass_routes_satisfy_curve_ode(p):
    for a, b in ((0, 1), (1, 0), (2, 3), (-95051, 210)):
        for terms in (0, 1, 2, 5, 9):
            coefficients = _weierstrass_coefficients(terms, a, b, p)
            assert coefficients == _weierstrass_coefficients_from_ode(terms, a, b, p)
            unit = [1, 0, *coefficients[1:]]
            differential = [(n - 1) * value for n, value in enumerate(unit)]
            for n in range(len(unit)):
                left = sum(differential[i] * differential[n - i] for i in range(n + 1))
                cube = sum(
                    unit[i] * unit[j] * unit[n - i - j]
                    for i in range(n + 1)
                    for j in range(n - i + 1)
                )
                right = cube + (a * unit[n - 2] if n >= 2 else 0)
                if n == 3:
                    right += b
                assert (left - right) % p == 0


@pytest.mark.parametrize("p", (2, 3, 5, 7, 13, 17, 41, 97, 257, 1009))
def test_manual_square_roots_against_exhaustive_map_and_reference(p):
    roots = {x * x % p: min(x, p - x) for x in range(p)}
    for value in range(p):
        assert square_root_manual(value, p) == roots.get(value)
        assert square_root_manual(value - 3 * p, p) == tonelli_shanks(value, p)
        if p != 2:
            assert legendre_manual(value, p) == (
                0 if value == 0 else 1 if value in roots else -1
            )


@pytest.mark.parametrize("p", (2_147_483_647, FIELD))
def test_large_manual_square_roots_and_both_valuations(p):
    random = Random(20261016)
    for _ in range(25):
        x = random.randrange(p)
        assert square_root_manual(x * x, p) == min(x, p - x)
        assert square_root_manual(x, p) == tonelli_shanks(x, p)


def test_sparse_derivatives_use_stored_exponents():
    # Sparse G=X^3*Y^4+7X^2*Y+11, with gaps retained in both variables.
    relation = EtaModularRelation(
        3, 6, 1, ((11,), (), (0, 7), (0, 0, 0, 0, 1)), None, 0
    )
    x, y, p = 3, 5, 101
    assert _partial(relation, x, y, p, 1, 0) == (3 * x * x * y**4 + 14 * x * y) % p
    assert _partial(relation, x, y, p, 0, 1) == (4 * x**3 * y**3 + 7 * x * x) % p
    assert _partial(relation, x, y, p, 1, 1) == (12 * x * x * y**3 + 14 * x) % p


@pytest.mark.parametrize("modulus", (None, 103))
def test_zero_j_partial_retains_nonzero_second_derivative(modulus):
    # Phi_11 has degree five in j; the linear-in-j shortcut misses this kernel.
    p, ell, a, b, j, g = 103, 11, 3, 12, 30, 90
    relation = eta_modular_relation(ell, modulus=modulus)
    assert _partial(relation, g, j, p, 0, 0) == 0
    assert _partial(relation, g, j, p, 0, 1) == 0
    assert _partial(relation, g, j, p, 0, 2) == 98
    targets = set(sea_elkies._isogenous_curves(a, b, p, relation, g))
    assert targets == {(11, 20, 0), (11, 83, 0)}
    kernel = kernel_from_isogenous_curve(ell, a, b, 11, 83, 0, p)
    assert kernel == (66, 8, 0, 61, 0, 1)
    assert velu_target_from_kernel(a, b, kernel, p) == (11, 83, 0)
    assert kernel_divides_division_polynomial(a, b, p, ell, kernel)
    assert checked_kernel_eigenvalue(a, b, p, ell, kernel) == 4
    order = 1 + sum(
        1 if (v := (x**3 + a * x + b) % p) == 0
        else 2 if pow(v, (p - 1) // 2, p) == 1 else 0
        for x in range(p)
    )
    assert order == 110
    assert (4 + p * pow(4, -1, ell)) % ell == (p + 1 - order) % ell


@pytest.mark.parametrize("ell", (3, 5, 7, 11, 13, 17, 19))
def test_constructed_kernels_and_traces_on_independently_counted_curves(ell):
    p, hits, signs = 1009, 0, set()
    for a, b in product(range(1, 7), repeat=2):
        if (4 * a**3 + 27 * b * b) % p == 0:
            continue
        result = elkies_trace_residue(a, b, p, ell)
        assert result == elkies_trace_residue(a, b, p, ell, integer_relation=True)
        if result is None:
            continue
        hits += 1
        signs.add(result.eigenvalue > ell // 2)
        order = 1 + sum(
            1
            if (v := (x**3 + a * x + b) % p) == 0
            else (2 if pow(v, (p - 1) // 2, p) == 1 else 0)
            for x in range(p)
        )
        assert result.trace == (p + 1 - order) % ell
        assert kernel_divides_division_polynomial(a, b, p, ell, result.kernel)
        assert result.kernel[-1] == 1 and len(result.kernel) == (ell + 1) // 2
        assert result.coordinate_sum == -result.kernel[-2] % p
        assert velu_target_from_kernel(a, b, result.kernel, p) == (
            result.target_a,
            result.target_b,
            result.coordinate_sum,
        )
        assert (
            kernel_from_isogenous_curve(
                ell, a, b, result.target_a, result.target_b, result.coordinate_sum, p
            )
            == result.kernel
        )
    assert hits > 0
    assert signs == {False, True}


def test_128_bit_eleven_and_twenty_three_torsion_kernel_signs():
    # Both signs occur on the challenge curves; expected traces are independently
    # derived from the public order certificates, not supplied to the algorithm.
    orders = {
        11279326: 233970423115425145498902418297807005944,
        210: 233970423115425145550826547352470124412,
    }
    for b, order in orders.items():
        for ell in (11, 23):
            result = elkies_trace_residue(-95051, b, FIELD, ell)
            assert result is not None
            assert result.trace == (FIELD + 1 - order) % ell
            assert kernel_divides_division_polynomial(
                -95051, b, FIELD, ell, result.kernel
            )


def test_invalid_kernel_and_different_curve_do_not_yield_a_trace():
    result = elkies_trace_residue(1, 1, 1009, 11)
    assert result is not None
    assert checked_kernel_eigenvalue(1, 1, 1009, 11, ()) is None
    assert checked_kernel_eigenvalue(1, 1, 1009, 11, result.kernel[:-1]) is None
    assert checked_kernel_eigenvalue(1, 2, 1009, 11, result.kernel) is None
    repeated = multiply((1, 1), (1, 1), 1009)
    assert checked_kernel_eigenvalue(1, 1, 1009, 5, repeated) is None
    random = Random(1)
    for _ in range(30):
        candidate = tuple(random.randrange(1009) for _ in range(5)) + (1,)
        if checked_kernel_eigenvalue(1, 1, 1009, 11, candidate) is not None:
            assert kernel_divides_division_polynomial(1, 1, 1009, 11, candidate)


def test_eta_target_mismatch_cannot_pass_independent_velu_check(monkeypatch):
    a, b, p, ell = 1, 1, 1009, 11
    accepted = elkies_trace_residue(a, b, p, ell)
    assert accepted is not None
    original = sea_elkies._isogenous_curves

    def forged_targets(curve_a, curve_b, field, relation, root):
        for target_a, target_b, coordinate_sum in original(
            curve_a, curve_b, field, relation, root
        ):
            yield (target_a + 1) % field, target_b, coordinate_sum

    monkeypatch.setattr(sea_elkies, "_isogenous_curves", forged_targets)
    monkeypatch.setattr(
        sea_elkies, "kernel_from_isogenous_curve", lambda *_: accepted.kernel
    )
    assert elkies_trace_residue(a, b, p, ell) is None


@pytest.mark.parametrize("p,ell", ((5, 3), (7, 3), (7, 5), (11, 13)))
def test_elkies_boundary_defers_to_exact_schoof(p, ell, monkeypatch):
    def unexpected_eta(*args, **kwargs):
        raise AssertionError("eta construction must not run outside the proved bound")

    monkeypatch.setattr(sea_elkies, "eta_modular_relation", unexpected_eta)
    assert elkies_trace_residue(1, 1, p, ell) is None


def test_two_torsion_intersection_is_rejected():
    # y^2=x^3+2x+3 over F_101 has two-torsion at x=-1; a monic linear
    # candidate of the correct degree must still fail the odd-torsion guard.
    p = 101
    x = p - 1
    assert gcd((-x % p, 1), (3, 2, 0, 1), p) != (1,)
    assert checked_kernel_eigenvalue(2, 3, p, 3, (-x % p, 1)) is None


def test_factor_guard_rejects_false_zero_remainder(monkeypatch):
    # Even a faulty divider reporting an empty remainder cannot certify
    # a quotient whose independently reconstructed product is wrong.
    monkeypatch.setattr(sea_elkies, "divide", lambda *args: ((0,), ()))
    assert not kernel_divides_division_polynomial(1, 1, 101, 3, (1,))


def test_unit_guard_rejects_false_bezout_quotient(monkeypatch):
    cubic, kernel = (1, 0, 0, 1), (0, 1)
    assert sea_elkies._unit_bezout_certificate(cubic, kernel, 101)
    monkeypatch.setattr(sea_elkies, "divide", lambda *args: ((), (1,)))
    assert not sea_elkies._unit_bezout_certificate(cubic, kernel, 101)


def test_derivative_guard_trims_characteristic_zero_leading_cell():
    # d=(11-1)/2=5 vanishes in F_5. The untrimmed derivative used to make
    # the polynomial divider try to invert a zero leading coefficient.
    kernel = (1, 1, 0, 0, 0, 1)
    assert checked_kernel_eigenvalue(1, 1, 5, 11, kernel) is None


@pytest.mark.parametrize("ell,p", ((2, 101), (4, 101), (9, 101), (11, 11), (3, 3)))
def test_auxiliary_domain_is_enforced(ell, p):
    with pytest.raises(ValueError, match="auxiliary prime"):
        elkies_trace_residue(1, 1, p, ell)
    with pytest.raises(ValueError, match="auxiliary prime"):
        checked_kernel_eigenvalue(1, 1, p, ell, (1, 1))


def test_exceptional_j_and_small_characteristic_explicitly_defer():
    assert elkies_trace_residue(0, 1, 101, 11) is None
    assert elkies_trace_residue(1, 0, 101, 11) is None
    assert elkies_trace_residue(1, 1, 7, 11) is None  # Nonunit Newton divisor.
    with pytest.raises(ValueError, match="singular"):
        elkies_trace_residue(0, 0, 101, 11)
