"""Level-three SEA arithmetic against independently counted curves and Schoof."""

from itertools import product

import pytest

from Python.Set8.sea_small_prime import (
    _factor_degrees_squarefree,
    atkin_trace_candidates_3,
    classical_phi3_at,
    count_points_with_level_three_elkies,
    curve_j_invariant,
    elkies_trace_residue_3,
)
from Python.Set8.schoof import _trace_mod_prime, count_points_schoof
from Python.Set8.elliptic_curve import FIELD, WEIERSTRASS, CURVE_ORDER


def _exhaustive_order(p: int, a: int, b: int) -> int:
    return 1 + sum(
        sum(y * y % p == (x**3 + a * x + b) % p for y in range(p))
        for x in range(p)
    )


def test_phi3_known_j_zero_specialization() -> None:
    # Schoof's worked example: Phi_3(0,T) = T(T-3)^3 modulo 7.
    assert classical_phi3_at(0, 7) == (0, 1, 6, 5, 1)
    assert curve_j_invariant(0, -1, 7) == 0
    assert atkin_trace_candidates_3(0, -1, 7) is None


def test_phi3_kronecker_coefficient_identity_mod_three() -> None:
    # This checks polynomial coefficients, not merely evaluation at F_3 points.
    for j in range(3):
        assert classical_phi3_at(j, 3) == (j * j % 3, -j % 3, 0, -j % 3, 1)


@pytest.mark.parametrize("p", (5, 7, 11, 13, 17, 19, 23, 31, 37, 41, 43))
def test_level_three_branches_match_exhaustive_count(p: int) -> None:
    for a, b in product(range(min(p, 5)), repeat=2):
        if (4 * a**3 + 27 * b**2) % p == 0:
            continue
        trace = (p + 1 - _exhaustive_order(p, a, b)) % 3
        elkies = elkies_trace_residue_3(a, b, p)
        atkin = atkin_trace_candidates_3(a, b, p)
        if elkies is not None:
            assert elkies == trace
        if atkin is not None:
            assert trace in atkin
        assert _trace_mod_prime(a, b, p, 3) == trace
        assert count_points_with_level_three_elkies(a, b, p).order == _exhaustive_order(
            p, a, b
        )


def test_level_three_branch_on_31_bit_field() -> None:
    p, a, b = 2_147_483_647, 2, 3
    assert count_points_with_level_three_elkies(a, b, p) == count_points_schoof(
        a, b, p
    )


def test_published_curve_atkin_restriction_is_independent_of_stated_order() -> None:
    a, b = WEIERSTRASS.a, WEIERSTRASS.b
    candidates = atkin_trace_candidates_3(a, b, FIELD)
    assert candidates == {0}
    assert elkies_trace_residue_3(a, b, FIELD) is None
    assert (FIELD + 1 - CURVE_ORDER) % 3 in candidates
    assert _trace_mod_prime(a, b, FIELD, 3) in candidates


def test_repeated_modular_specialization_is_rejected() -> None:
    with pytest.raises(ValueError):
        _factor_degrees_squarefree((1, 2, 1), 5)
