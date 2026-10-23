"""General Atkin candidate completeness and equal-factor-degree safeguards."""

from itertools import product

import pytest
import Python.Set8.sea_atkin as sea_atkin

from Python.Set8.division_polynomials import multiply, power_mod
from Python.Set8.elliptic_curve import FIELD
from Python.Set8.eta_modular import EtaModularRelation
from Python.Set8.sea_atkin import (
    _compose,
    _prime_divisors,
    atkin_candidates_from_projective_order,
    atkin_restriction,
    equal_factor_degree,
)
from Python.Set8.schoof import _PolynomialQuotient
from Python.Set8.sea_small_prime import _factor_degrees_squarefree
from Python.Set8.Solution8_59 import published_order_certificates


def test_ramified_eta_fibers_defer_to_exact_schoof():
    assert atkin_restriction(0, 1, 101, 11) is None  # j = 0
    assert atkin_restriction(1, 0, 101, 11) is None  # j = 1728


def test_equal_degree_alone_does_not_bypass_the_whole_fiber_inverse_check(monkeypatch):
    # X^4-2 is irreducible here, so the orbit controller accepts order four.
    # A relation independent of j has a zero j-partial and cannot pass the
    # reconstruction domain. Inject it at the data boundary to check that
    # a successful degree scan cannot bypass the new all-root guard.
    relation = EtaModularRelation(3, 6, 1, ((-2,), (), (), (), (1,)), 101, 0)
    assert equal_factor_degree(relation.specialize(1, 101), 101, 3) == 4
    monkeypatch.setattr(sea_atkin, "eta_modular_relation", lambda *args, **kwargs: relation)
    assert atkin_restriction(2, 3, 101, 3) is None


def test_prime_divisor_scan_matches_manual_trial_reference():
    for value in (*range(2049), 65535, 65537, 99991, 99999):
        expected = tuple(
            q for q in range(2, value + 1)
            if value % q == 0 and all(q % d for d in range(2, q))
        )
        assert _prime_divisors(value) == expected


def _projective_image(matrix, slope, ell):
    a, b, c, d = matrix
    x, y = (b, d) if slope is None else (a + b * slope, c + d * slope)
    return None if x % ell == 0 else y * pow(x, -1, ell) % ell


@pytest.mark.parametrize("ell", (3, 5, 7, 11))
def test_companion_candidates_equal_exhaustive_irreducible_gl2_actions(ell):
    squares = {x * x % ell for x in range(ell)}
    observed = {}
    for a, b, c, d in product(range(ell), repeat=4):
        determinant = (a * d - b * c) % ell
        trace = (a + d) % ell
        if not determinant or (trace * trace - 4 * determinant) % ell in squares:
            continue

        matrix = a, b, c, d
        current, order = _projective_image(matrix, None, ell), 1
        while current is not None and order <= ell + 1:
            current = _projective_image(matrix, current, ell)
            order += 1
        assert order <= ell + 1
        observed.setdefault((determinant, order), set()).add(trace)
    for determinant in range(1, ell):
        for order in range(2, ell + 2):
            if (ell + 1) % order:
                continue
            candidates = atkin_candidates_from_projective_order(ell, determinant, order)
            assert set(candidates) == observed.get((determinant, order), set())
            assert set(candidates) == {-t % ell for t in candidates}


def test_mixed_factor_lcm_is_not_accepted_as_an_equal_factor_degree():
    p = 5
    factors = ((2, 0, 1), (1, 1, 1), (3, 2, 1), (1, 1, 0, 1), (1, 2, 0, 1))
    monic = (1,)
    for factor in factors:
        monic = multiply(monic, factor, p)
    assert _factor_degrees_squarefree(monic, p) == (2, 2, 2, 3, 3)
    assert power_mod((0, 1), p**6, monic, p) == (0, 1)
    # The Frobenius permutation has order six, but no factor has degree six.
    assert equal_factor_degree(monic, p, 11) is None


def test_repeated_and_fixed_modular_fibers_are_rejected():
    repeated = (1,)
    for _ in range(6):
        repeated = multiply(repeated, (2, 0, 1), 5)
    assert equal_factor_degree(repeated, 5, 11) is None
    assert equal_factor_degree((0, 0, 0, 0, 1), 5, 3) is None


def test_zero_leading_derivative_cell_is_trimmed_before_gcd():
    # In characteristic five, d(x^20 + 1)/dx is zero. The untrimmed
    # twenty zero cells used to make Euclid invert a zero leading cell.
    monic = (1,) + (0,) * 19 + (1,)
    assert equal_factor_degree(monic, 5, 19) is None


def test_independent_orbit_counter_trims_zero_leading_derivative():
    monic = (1, 0, 0, 0, 1, 1, 1)
    assert _factor_degrees_squarefree(monic, 3) == (6,)
    assert equal_factor_degree(monic, 3, 5) == 6


def test_fast_frobenius_seed_and_reused_cache_match_direct_power():
    # Degree 96 selects the Newton reducer. The direct binary power uses a
    # separate long-division implementation, so this catches array/bit-order
    # errors in the initial seed and in later reused cache entries.
    p, degree = 5, 96
    monic = (1, 2) + (0,) * (degree - 2) + (1,)
    quotient = _PolynomialQuotient(p, monic)
    x = (0, 1)
    powers = [quotient.power(x, p)]
    assert powers[0] == power_mod(x, p, monic, p)

    def cached_power(iterations: int):
        result, bit = x, 0
        while iterations:
            if bit == len(powers):
                powers.append(_compose(quotient, powers[-1], powers[-1]))
            if iterations & 1:
                result = _compose(quotient, result, powers[bit])
            iterations >>= 1
            bit += 1
        return result

    for iterations in (1, 3, 2, 5):
        assert cached_power(iterations) == power_mod(x, p**iterations, monic, p)
    assert len(powers) == 3
    assert len(quotient._reverse_inverse) > 1


@pytest.mark.parametrize("p,ell", ((5, 3), (3, 5)))
def test_equal_degree_controller_against_all_small_monic_fibers(p, ell):
    # This reference counts Frobenius orbits for every squarefree monic
    # polynomial, independently of the candidate-order/prime-divisor scan.
    for low in product(range(p), repeat=ell + 1):
        monic = low + (1,)
        try:
            degrees = _factor_degrees_squarefree(monic, p)
        except ValueError:
            expected = None
        else:
            expected = (
                degrees[0]
                if degrees and degrees[0] > 1 and len(set(degrees)) == 1
                and (ell + 1) % degrees[0] == 0
                else None
            )
        assert equal_factor_degree(monic, p, ell) == expected, monic


@pytest.mark.parametrize("ell", (3, 5, 7, 11, 13, 17, 19, 23, 29, 31))
def test_general_restrictions_contain_independently_certified_published_traces(ell):
    for certificate in published_order_certificates():
        restriction = atkin_restriction(certificate.a, certificate.b, FIELD, ell)
        assert restriction == atkin_restriction(
            certificate.a, certificate.b, FIELD, ell, integer_relation=True
        )
        if restriction is not None:
            trace = FIELD + 1 - certificate.order
            assert trace != 0  # A separate ordinary-reduction witness for this check.
            assert trace % ell in restriction.candidates
            assert (ell + 1) % restriction.projective_order == 0


@pytest.mark.parametrize("ell,p", ((2, 101), (9, 101), (11, 11), (3, 3)))
def test_invalid_domain_is_rejected(ell, p):
    with pytest.raises(ValueError, match="auxiliary prime"):
        atkin_restriction(1, 1, p, ell)


def test_special_j_and_nonunit_newton_characteristic_defer():
    assert atkin_restriction(0, 1, 101, 11) is None
    assert atkin_restriction(1, 0, 101, 11) is None
    assert atkin_restriction(1, 1, 7, 11) is None
    with pytest.raises(ValueError, match="singular"):
        atkin_restriction(0, 0, 101, 11)


def test_empty_candidate_sets_and_invalid_orders():
    # The determinant square class distinguishes allowed projective orders.
    assert atkin_candidates_from_projective_order(3, 1, 4) == ()
    for ell, determinant, order in ((3, 0, 2), (4, 1, 5), (5, 1, 1), (5, 1, 4)):
        with pytest.raises(ValueError):
            atkin_candidates_from_projective_order(ell, determinant, order)
