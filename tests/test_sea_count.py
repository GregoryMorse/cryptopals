"""Full SEA reconstruction, signed matching completeness and bounded fallback."""

from dataclasses import replace
from itertools import product
from math import isqrt
from types import SimpleNamespace

import pytest

from Python.Set8.elliptic_curve import WeierstrassCurve
from Python.Set8.prime_field import SquareRootSearchExhausted, square_root_manual
from Python.Set8.schoof_primes import select_odd_auxiliaries
from Python.Set8.sea import (
    PrimeObservation,
    _certify_observation,
    _two_list_matches,
    count_points_sea,
    verify_certified_count,
)


def _exhaustive_order(p, a, b):
    counts = [0] * p
    for y in range(p):
        counts[y * y % p] += 1
    return 1 + sum(counts[(x**3 + a * x + b) % p] for x in range(p))


@pytest.mark.parametrize("a,b", ((0, 1), (1, 0)))
def test_ramified_eta_fibers_use_exact_schoof_completion(a, b):
    result = count_points_sea(a, b, 101, verify_observations=False)
    assert result.order == _exhaustive_order(101, a, b)
    assert all(item.method == "schoof" for item in result.observations)


@pytest.mark.parametrize("p", (5, 7, 11, 13, 17, 31))
def test_full_count_on_small_smooth_curves(p):
    for a, b in product(range(min(5, p)), repeat=2):
        if (4 * a**3 + 27 * b * b) % p == 0:
            continue
        result = count_points_sea(a, b, p, verify_observations=False)
        assert result.order == _exhaustive_order(p, a, b)
        assert result.point_attempts <= p.bit_length()
        assert all(result.trace % o.ell in o.candidates for o in result.observations)
        ordinary = False
        for observation in result.observations:
            if p <= max(7, observation.ell):
                assert observation.method == "schoof"
            if observation.method == "atkin":
                assert ordinary
            if len(observation.candidates) == 1 and observation.candidates[0] != 0:
                ordinary = True


@pytest.mark.parametrize("multiple", (None, 1, 2, 3, 7))
@pytest.mark.parametrize("manual_tables", (False, True))
def test_signed_two_list_matches_equal_all_brute_force_lifts(multiple, manual_tables):
    curve = WeierstrassCurve(101, 1, 1)
    point = None if multiple is None else curve.scale((0, 1), multiple)
    cases = (
        (1, 0, 20, [(3, (0, 1, 2)), (5, (0, 1, 2, 3, 4)), (7, tuple(range(7)))]),
        (11, 10, 20, [(3, (0, 2)), (5, (1, 3)), (7, (0, 1, 4))]),
        (3, 2, 4, [(5, tuple(range(5)))]),
        (101, 100, 10, []),
        (1, 0, 5, [(11, tuple(range(11)))]),
    )
    for modulus, base, bound, data in cases:
        restrictions = [PrimeObservation(ell, "atkin", values) for ell, values in data]
        expected = {
            t
            for t in range(-bound, bound + 1)
            if (t - base) % modulus == 0
            and all(t % o.ell in o.candidates for o in restrictions)
            and curve.scale(point, curve.prime + 1 - t) is None
        }
        actual, work = _two_list_matches(
            curve,
            point,
            base,
            modulus,
            restrictions,
            bound,
            20000,
            manual_tables=manual_tables,
        )
        assert actual is not None
        assert sorted(actual) == sorted(expected)
        assert work <= 20000


@pytest.mark.parametrize("manual_tables", (False, True))
def test_budget_exhaustion_discards_partial_matches_including_collision_buckets(
    manual_tables,
):
    curve = WeierstrassCurve(101, 1, 1)
    restrictions = [
        PrimeObservation(ell, "atkin", tuple(range(ell))) for ell in (3, 5, 7)
    ]
    for budget in (0, 1, 10, 37, 40):
        result, work = _two_list_matches(
            curve, None, 0, 1, restrictions, 20, budget, manual_tables=manual_tables
        )
        assert result is None
        assert work <= budget
    complete, _ = _two_list_matches(
        curve, None, 0, 1, restrictions, 20, 20000, manual_tables=manual_tables
    )
    assert complete is not None
    assert sorted(complete) == list(range(-20, 21))


@pytest.mark.parametrize("manual", (False, True))
def test_matching_work_retains_charges_from_declined_passes(manual):
    result = count_points_sea(
        1,
        1,
        97,
        verify_observations=False,
        matching_budget=8,
        manual_ordering=manual,
        manual_tables=manual,
        manual_group=manual,
    )
    assert result.order == _exhaustive_order(97, 1, 1)
    assert result.schoof_refinements == 1
    assert result.matching_work == 8 + 5


@pytest.mark.parametrize("integer", (False, True))
def test_zero_matching_budget_completes_by_exact_schoof_refinement(integer):
    result = count_points_sea(
        2,
        3,
        1009,
        integer_relation=integer,
        matching_budget=0,
        verify_observations=False,
    )
    assert result.order == 1068
    assert result.schoof_refinements > 0
    assert result.point_attempts == result.matching_work == 0
    assert any(o.method == "atkin+schoof" for o in result.observations)


@pytest.mark.parametrize(
    "candidates,residue,expected,method",
    (
        ((2, 13, 24), 2, (2,), "atkin+schoof-checked"),
        ((1, 2, 3), 2, (1, 2, 3), "atkin+schoof-checked"),
        ((1, 3), 2, (2,), "atkin+schoof-corrected"),
        ((), 2, (2,), "atkin+schoof-corrected"),
    ),
)
def test_schoof_certifies_or_repairs_sea_candidate_sets(
    candidates, residue, expected, method
):
    item = _certify_observation(PrimeObservation(11, "atkin", candidates, 5), residue)
    assert (item.ell, item.candidates, item.method, item.projective_order) == (
        11,
        expected,
        method,
        5,
    )


@pytest.mark.parametrize("integer", (False, True))
def test_certified_sea_route_uses_exact_schoof_and_crt(integer):
    observed = []
    result = count_points_sea(
        2,
        3,
        1009,
        integer_relation=integer,
        verify_observations=True,
        progress=observed.append,
    )
    assert result.order == 1068
    assert result.schoof_cross_checks == len(result.observations) > 0
    assert tuple(item.ell for item in result.observations) == tuple(
        select_odd_auxiliaries(1009, 2 * isqrt(1009) + 2)
    )
    assert result.point_attempts == result.matching_work == 0
    assert all(
        result.trace % item.ell in item.candidates for item in result.observations
    )
    assert any("schoof-checked" in item.method for item in observed)


def test_default_count_uses_certified_completion():
    result = count_points_sea(2, 3, 1009)
    assert result.order == 1068
    assert result.schoof_cross_checks == len(result.observations)
    assert result.point_attempts == result.matching_work == 0
    assert verify_certified_count(result)


def test_independent_verifier_rejects_tampered_sea_transcript():
    result = count_points_sea(2, 3, 1009)
    assert verify_certified_count(result)
    assert not verify_certified_count(replace(result, trace=result.trace + 1))
    assert not verify_certified_count(replace(result, order=result.order + 1))
    assert not verify_certified_count(replace(result, modulus=result.modulus + 1))
    assert not verify_certified_count(replace(result, schoof_cross_checks=0))
    first = replace(result.observations[0], candidates=())
    assert not verify_certified_count(
        replace(result, observations=(first, *result.observations[1:]))
    )


def test_certified_route_repairs_incorrect_elkies_observations(monkeypatch):
    monkeypatch.setattr(
        "Python.Set8.sea.elkies_trace_residue",
        lambda *args, **kwargs: SimpleNamespace(trace=0),
    )
    result = count_points_sea(2, 3, 1009, verify_observations=True)
    assert result.order == 1068
    assert result.schoof_cross_checks == len(result.observations)
    assert any("schoof-corrected" in item.method for item in result.observations)


def test_certified_route_repairs_empty_atkin_observations(monkeypatch):
    monkeypatch.setattr(
        "Python.Set8.sea.elkies_trace_residue", lambda *args, **kwargs: None
    )
    monkeypatch.setattr(
        "Python.Set8.sea.atkin_restriction",
        lambda *args, **kwargs: SimpleNamespace(candidates=(), projective_order=None),
    )
    result = count_points_sea(2, 3, 1009, verify_observations=True)
    assert result.order == 1068
    assert result.schoof_cross_checks == len(result.observations)
    assert any(item.method == "atkin+schoof-corrected" for item in result.observations)


@pytest.mark.parametrize("branch", ("elkies", "atkin"))
def test_certified_route_records_sea_branch_failure_and_completes(monkeypatch, branch):
    def failed(*args, **kwargs):
        raise ArithmeticError(f"synthetic {branch} failure")

    if branch == "elkies":
        monkeypatch.setattr("Python.Set8.sea.elkies_trace_residue", failed)
    else:
        monkeypatch.setattr(
            "Python.Set8.sea.elkies_trace_residue", lambda *args, **kwargs: None
        )
        monkeypatch.setattr("Python.Set8.sea.atkin_restriction", failed)
    with pytest.raises(ArithmeticError, match=f"synthetic {branch} failure"):
        count_points_sea(2, 3, 1009, verify_observations=False)
    result = count_points_sea(2, 3, 1009, verify_observations=True)
    assert result.order == 1068
    assert result.schoof_cross_checks == len(result.observations)
    assert any(
        item.method == "schoof-after-sea-error+schoof-checked"
        and item.diagnostic == f"ArithmeticError: synthetic {branch} failure"
        for item in result.observations
    )


def test_certified_route_reuses_manual_schoof_fallback_once_per_prime(monkeypatch):
    from Python.Set8 import sea

    original = sea._trace_mod_prime
    calls = []

    def counted(a, b, field, ell):
        calls.append(ell)
        return original(a, b, field, ell)

    monkeypatch.setattr(sea, "elkies_trace_residue", lambda *args, **kwargs: None)
    monkeypatch.setattr(sea, "atkin_restriction", lambda *args, **kwargs: None)
    monkeypatch.setattr(sea, "_trace_mod_prime", counted)
    result = count_points_sea(2, 3, 1009, verify_observations=True)
    assert result.order == 1068
    assert calls == [item.ell for item in result.observations]


def test_nonresidue_budget_failure_is_distinct_from_a_nonsquare():
    with pytest.raises(SquareRootSearchExhausted):
        square_root_manual(4, 17, nonresidue_budget=0)
    assert square_root_manual(3, 17, nonresidue_budget=0) is None
    assert square_root_manual(4, 17) == 2
    with pytest.raises(ValueError, match="nonnegative"):
        square_root_manual(4, 17, nonresidue_budget=-1)


def test_real_prime_with_no_nonresidue_in_the_fast_search_still_completes():
    # The first nonresidue modulo 8089 is 17. The 13-trial fast budget
    # exhausts at candidates 2..14. Its complete manual reference still works.
    p = 8089
    with pytest.raises(SquareRootSearchExhausted):
        square_root_manual(4, p, nonresidue_budget=p.bit_length())
    assert square_root_manual(4, 8089) == 2
    result = count_points_sea(1, 1, 8089, verify_observations=False)
    assert result.order == _exhaustive_order(8089, 1, 1) == 8076
    assert result.matching_work == 0
    assert result.point_attempts == 1


def test_supersingular_nonspecial_curve_never_uses_ordinary_atkin_restrictions():
    result = count_points_sea(-3, -6, 13, verify_observations=False)
    assert result.order == 14 and result.trace == 0
    assert result.ordinary_witness is None
    assert all(o.method != "atkin" for o in result.observations)


def test_invalid_inputs_and_progress_observations():
    for a, b, p in ((0, 0, 101), (1, 1, 3), (1, 1, 9)):
        with pytest.raises(ValueError):
            count_points_sea(a, b, p)
    with pytest.raises(ValueError, match="nonnegative"):
        count_points_sea(1, 1, 101, matching_budget=-1)
    observed = []
    result = count_points_sea(
        2,
        3,
        1009,
        matching_budget=0,
        progress=observed.append,
        verify_observations=False,
    )
    assert any(o.method == "atkin" for o in observed)
    assert observed[-1].method == "atkin+schoof"
    assert result.observations[-1] == observed[-1]
