"""Independent checks of the migrated Schoof point-counting algorithm."""

import os
from itertools import product
from random import Random

import pytest

from Python.Set8.division_polynomials import (
    divide,
    divide_reference,
    division_polynomial,
    division_polynomial_division_free,
    gcd,
    multiply,
    multiply_reference,
    power_mod,
)
from Python.Set8.elliptic_curve import CURVE_ORDER, FIELD, WEIERSTRASS, WeierstrassCurve
from Python.Set8.order_certificate import certify_curve_order
from Python.Set8.schoof import (
    _PolynomialQuotient,
    _TorsionComponent,
    _TorsionRing,
    _trace_mod_prime,
    _trace_on_component,
    count_points_schoof,
    count_points_schoof_elementary,
    count_points_schoof_odd,
)
from Python.Set8.schoof_primes import next_prime, select_odd_auxiliaries, trial_prime
from Python.Set8.Solution8_59 import count_curve_order, published_order_certificates


def _enumerate_order(prime: int, a: int, b: int) -> int:
    return 1 + sum(
        1
        if (rhs := (x**3 + a * x + b) % prime) == 0
        else 2
        if pow(rhs, (prime - 1) // 2, prime) == 1
        else 0
        for x in range(prime)
    )


@pytest.mark.parametrize("prime", (5, 7, 11, 101, 1009, FIELD))
def test_division_free_recurrence_matches_tagged_exact_division(prime: int) -> None:
    # Include singular cubics, zero coefficients, equivalent signed inputs,
    # and indices equal to the characteristic: the polynomial identities
    # themselves require neither smoothness nor prime-to-characteristic n.
    curves = ((0, 0), (0, 1), (2, 3), (-95051, 11279326), (prime + 2, 3 - prime))
    for a, b in curves:
        for index in (1, 3, 5, 7, 9, 11, 13, 17, 19, 23, 29):
            assert division_polynomial_division_free(index, a, b, prime) == (
                division_polynomial(index, a, b, prime)
            )


@pytest.mark.parametrize("index,prime", ((0, 101), (-1, 101), (2, 101), (5, 3)))
def test_division_polynomial_routes_reject_invalid_domain(
    index: int, prime: int
) -> None:
    for route in (division_polynomial, division_polynomial_division_free):
        with pytest.raises(ValueError):
            route(index, 2, 3, prime)


@pytest.mark.parametrize(
    "size", ((64, 64), (65, 66), (127, 131), (257, 257), (65, 130))
)
@pytest.mark.parametrize("prime", (101, 233970423115425145524320034830162017933))
def test_large_polynomial_multiplication_matches_schoolbook(
    size: tuple[int, int], prime: int
) -> None:
    left = tuple((i * i + 17 * i + 29) % prime for i in range(size[0]))
    right = tuple((3 * i * i + 11 * i + 47) % prime for i in range(size[1]))
    assert multiply(left, right, prime) == multiply_reference(left, right, prime)


@pytest.mark.parametrize("prime", (5, 7, 11, 13, 17, 19, 23, 31, 37, 41, 43, 47, 53))
def test_schoof_trace_matches_exhaustive_enumeration(prime: int) -> None:
    for a, b in product(range(3), repeat=2):
        if (4 * a**3 + 27 * b**2) % prime == 0:
            continue
        certificate = count_points_schoof(a, b, prime)
        odd = count_points_schoof_odd(a, b, prime)
        assert certificate.order == _enumerate_order(prime, a, b)
        assert odd.order == certificate.order
        assert all(ell > 2 and ell != prime for ell, _ in odd.residues)
        assert certificate.order == prime + 1 - certificate.trace
        assert certificate.modulus > 4 * prime**0.5
        assert all(
            certificate.trace % modulus == residue
            for modulus, residue in certificate.residues
        )


def test_schoof_rejects_singular_and_composite_fields() -> None:
    with pytest.raises(ValueError):
        count_points_schoof(2, 3, 11)
    with pytest.raises(ValueError):
        count_points_schoof(1, 1, 9)


@pytest.mark.parametrize("prime,a,b", ((11, 1, 1), (101, 2, 3), (1009, 2, 3)))
def test_schoof_elementary_crt_stop_matches_enumeration(
    prime: int, a: int, b: int
) -> None:
    certificate = count_points_schoof_elementary(a, b, prime)
    assert certificate.modulus > 2 * prime
    assert -prime <= certificate.trace <= prime
    assert certificate.order == _enumerate_order(prime, a, b)


def test_schoof_progress_reports_exact_crt_inputs() -> None:
    observed: list[tuple[int, int]] = []
    certificate = count_points_schoof(
        2, 3, 1009, lambda ell, residue: observed.append((ell, residue))
    )
    assert tuple(observed) == certificate.residues
    assert certificate.order == _enumerate_order(1009, 2, 3)


def test_exact_auxiliary_primality_and_bounded_search() -> None:
    for value in range(1000):
        expected = value >= 2 and all(value % d for d in range(2, value))
        assert trial_prime(value) == expected
    assert trial_prime(104729)
    assert not trial_prime(3215031751)
    for previous in range(1, 200):
        result = next_prime(previous)
        assert previous < result <= 2 * previous
        assert trial_prime(result)
        assert not any(trial_prime(n) for n in range(previous + 1, result))
    with pytest.raises(ValueError):
        next_prime(0)


@pytest.mark.parametrize("field", (5, 7, 11, 101, 1009, FIELD))
@pytest.mark.parametrize("bound", (0, 1, 7, 100, 1 << 512))
def test_exact_odd_prefix_is_complete_minimal_and_within_fuel(
    field: int, bound: int
) -> None:
    from math import prod

    primes = select_odd_auxiliaries(field, bound)
    assert len(primes) <= (2 * bound).bit_length()
    assert tuple(sorted(set(primes))) == primes
    assert all(trial_prime(prime) and prime > 2 and prime != field for prime in primes)
    assert prod(primes) > 2 * bound
    assert not primes or prod(primes[:-1]) <= 2 * bound


def test_exact_prefix_rejects_invalid_bounds_and_preserves_recorded_residues() -> None:
    with pytest.raises(ValueError):
        select_odd_auxiliaries(3, 10)
    with pytest.raises(ValueError):
        select_odd_auxiliaries(101, -1)
    observed: list[tuple[int, int]] = []
    counted = count_points_schoof_odd(
        2, 3, 1009, lambda ell, residue: observed.append((ell, residue))
    )
    assert counted.residues == tuple(observed)
    assert counted.order == _enumerate_order(1009, 2, 3)


@pytest.mark.parametrize("prime", (5, 7, 11, 13, 17, 19))
def test_schoof_two_torsion_gcd_matches_rational_cubic_roots(prime: int) -> None:
    for a, b in product(range(prime), repeat=2):
        if (4 * a**3 + 27 * b**2) % prime == 0:
            continue
        has_root = any((x**3 + a * x + b) % prime == 0 for x in range(prime))
        residue = _trace_mod_prime(a, b, prime, 2)
        assert residue == (0 if has_root else 1)
        assert residue == (prime + 1 - _enumerate_order(prime, a, b)) % 2


def test_torsion_pair_arithmetic_evaluates_at_real_three_torsion_point() -> None:
    prime, a, b = 1009, 2, 3
    x, y = 841, 163
    ring = _TorsionRing(prime, a, b, division_polynomial(3, a, b, prime))
    left = ((1, 2, 3), (4, 5))
    right = ((7, 0, 11), (9, 2))

    def evaluate(value: tuple[tuple[int, ...], tuple[int, ...]]) -> int:
        constant, times_y = value
        return (
            sum(coefficient * x**index for index, coefficient in enumerate(constant))
            + y
            * sum(coefficient * x**index for index, coefficient in enumerate(times_y))
        ) % prime

    assert (y * y - (x**3 + a * x + b)) % prime == 0
    assert (
        sum(
            coefficient * x**index
            for index, coefficient in enumerate(division_polynomial(3, a, b, prime))
        )
        % prime
        == 0
    )
    assert WeierstrassCurve(prime, a, b).scale((x, y), 3) is None
    assert evaluate(ring.mul(ring.y, ring.y)) == (x**3 + a * x + b) % prime
    assert evaluate(ring.mul(left, right)) == evaluate(left) * evaluate(right) % prime
    assert evaluate(ring.power(left, 13)) == pow(evaluate(left), 13, prime)


def test_schoof_five_torsion_has_nonunit_target_coordinate() -> None:
    """The global trace match masks an invalid point on one torsion factor."""
    prime, a, b, ell = 59, 2, 2, 5
    ring = _TorsionRing(prime, a, b, division_polynomial(ell, a, b, prime))
    point = (ring.x, ring.y, ring.one)
    frobenius = (
        ring.power(ring.x, prime),
        ring.power(ring.y, prime),
        ring.one,
    )
    frobenius_twice = (
        ring.power(frobenius[0], prime),
        ring.power(frobenius[1], prime),
        ring.one,
    )
    target = ring.add_points(frobenius_twice, ring.scale_point(point, prime % ell))
    z_constant, z_times_y = target[2]
    polynomials = ring.polys
    norm = polynomials.add(
        polynomials.mul(z_constant, z_constant),
        polynomials.neg(polynomials.mul(polynomials.mul(z_times_y, z_times_y), ring.f)),
    )
    assert target[2] != ring.zero
    factor = gcd(norm, polynomials.modulus, prime)
    assert factor == (20, 8, 1)
    assert all(
        divide(component, factor, prime)[1] == ()
        for coordinate in target
        for component in coordinate
    )
    candidate = ring.scale_point(frobenius, 1)
    assert divide(candidate[2][0], factor, prime)[1] == (1,)
    assert ring.same_point(target, candidate)
    repaired = _TorsionComponent(prime, a, b, factor)
    repaired_point = (repaired.x, repaired.y, repaired.one)
    repaired_frobenius = (
        repaired.power(repaired.x, prime),
        repaired.power(repaired.y, prime),
        repaired.one,
    )
    repaired_twice = (
        repaired.power(repaired_frobenius[0], prime),
        repaired.power(repaired_frobenius[1], prime),
        repaired.one,
    )
    repaired_target = repaired.add_points(
        repaired_twice, repaired.scale_point(repaired_point, prime % ell)
    )
    assert repaired_target != repaired.infinity()
    assert repaired_target[2] != repaired.zero
    assert repaired.same_point(repaired_target, repaired_frobenius)
    assert _trace_on_component(repaired, prime, ell) == 1
    assert count_points_schoof(a, b, prime).order == _enumerate_order(prime, a, b)


def test_quadratic_torsion_factor_splits_both_y_signs() -> None:
    ring = _TorsionComponent(11, 2, 2, (10, 1))
    value = ((7,), (1,))  # y - 4, with y² = 5 at x = 1.
    children = ring.split(value)
    assert len(children) == 2
    assert {child.y_root for child in children} == {(4,), (7,)}
    assert {child.project(value) for child in children} == {
        child.zero for child in children
    } | {((3,), ())}
    assert all(
        child.polys.mul(child.y_root, child.y_root) == child.f for child in children
    )


def test_linear_factor_children_reduce_inherited_y_root() -> None:
    # y = x + 3 on (x - 1)(x - 2); each factor needs its own remainder.
    ring = _TorsionComponent(11, 2, 2, (2, 8, 1), (3, 1))
    children = ring.split(((10, 1), ()))  # Norm(x - 1) has gcd x - 1.
    assert {child.polys.modulus for child in children} == {(10, 1), (9, 1)}
    assert {child.y_root for child in children} == {(4,), (5,)}
    assert all(child.y == (child.y_root, ()) for child in children)


def test_torsion_coefficient_reduction_matches_long_division() -> None:
    prime = 1009
    modulus = division_polynomial(3, 2, 3, prime)
    quotient = _PolynomialQuotient(prime, modulus)
    for length in range(13):
        for seed in range(12):
            coefficients = tuple(
                (index * index + 17 * seed * index - 23 * seed + 5) % prime
                for index in range(length)
            )
            assert (
                quotient.reduce(coefficients) == divide(coefficients, modulus, prime)[1]
            )


def test_polynomial_division_reconstructs_nonmonic_dividends() -> None:
    for prime in (5, 101, 1009):
        for divisor_length in range(1, 6):
            for dividend_length in range(9):
                for seed in range(4):
                    divisor = tuple(
                        (17 * index * index + 11 * seed + 3) % prime
                        for index in range(divisor_length - 1)
                    ) + (1 + (seed + 1) % (prime - 1) + (seed % 3 - 1) * prime,)
                    dividend = tuple(
                        23 * index * index - 7 * seed * index + seed - 5
                        for index in range(dividend_length)
                    )
                    quotient, remainder = divide(dividend, divisor, prime)
                    assert (quotient, remainder) == divide_reference(
                        dividend, divisor, prime
                    )
                    assert len(remainder) < len(divisor)
                    rebuilt = [0] * max(
                        len(dividend),
                        len(remainder),
                        len(quotient) + len(divisor) - 1,
                    )
                    for index, coefficient in enumerate(remainder):
                        rebuilt[index] += coefficient
                    for i, coefficient in enumerate(quotient):
                        for j, other in enumerate(divisor):
                            rebuilt[i + j] += coefficient * other
                    expected = [coefficient % prime for coefficient in dividend]
                    actual = [coefficient % prime for coefficient in rebuilt]
                    while expected and expected[-1] == 0:
                        expected.pop()
                    while actual and actual[-1] == 0:
                        actual.pop()
                    assert actual == expected


def test_challenge59_bonus_counts_a_curve_without_supplied_order() -> None:
    curve = WeierstrassCurve(1009, 2, 3)
    certificate = count_curve_order(curve)
    assert certificate.order == _enumerate_order(1009, 2, 3) == 1068


def test_31_bit_schoof_result_has_independent_hasse_certificate() -> None:
    curve = WeierstrassCurve(2_147_483_647, 2, 3)
    count = count_curve_order(curve)
    certificate = certify_curve_order(curve, count.order)
    assert count.order == 2_147_477_024
    assert certificate.guaranteed_point_order > certificate.hasse_interval_width_bound


def test_published_psi5_matches_lean_bezout_certificate() -> None:
    expected = (
        90033186670036954751298830377,
        233970423110651236017486899728757701973,
        112068689752631556297762310,
        233970423115423624432915291907331914413,
        13014759666539222155795,
        233970423115425145453393985593261037437,
        227093403121869060,
        233970423115425145524319777523470267693,
        233970423115425145524320033881519294828,
        4286143880,
        233970423115425145524320034830156124771,
        0,
        5,
    )
    assert division_polynomial(5, WEIERSTRASS.a, WEIERSTRASS.b, FIELD) == expected


def _check_published_base_residue(ell: int) -> None:
    """Cross-check the actual large-field torsion path against its certified order."""
    expected_trace = FIELD + 1 - CURVE_ORDER
    assert (
        _trace_mod_prime(WEIERSTRASS.a, WEIERSTRASS.b, FIELD, ell)
        == expected_trace % ell
    )


@pytest.mark.parametrize("ell", (2, 3, 5, 7, 11, 13, 17, 19, 23))
def test_published_128_bit_curve_initial_schoof_residues(ell: int) -> None:
    _check_published_base_residue(ell)


@pytest.mark.skipif(
    os.environ.get("CRYPTOPALS_FULL_SCHOOF") != "1",
    reason="set CRYPTOPALS_FULL_SCHOOF=1 for the long 128-bit Schoof residue run",
)
@pytest.mark.parametrize("ell", (29, 31, 37, 41, 43, 47, 53, 59))
def test_published_128_bit_curve_extended_schoof_residues(ell: int) -> None:
    _check_published_base_residue(ell)


def test_all_published_128_bit_curve_orders_have_large_point_certificates() -> None:
    certificates = published_order_certificates()
    assert len(certificates) == 4
    for certificate in certificates:
        curve = WeierstrassCurve(certificate.field, certificate.a, certificate.b)
        assert certificate.witness is not None
        assert curve.contains(certificate.witness)
        assert curve.scale(certificate.witness, certificate.order) is None
        assert (
            certificate.guaranteed_point_order > certificate.hasse_interval_width_bound
        )


def test_point_order_certificate_rejects_wrong_in_range_order() -> None:
    with pytest.raises(RuntimeError):
        certify_curve_order(WeierstrassCurve(11, 2, 1), 17, candidate_limit=12)


def test_published_five_torsion_frobenius_square_certificate_target() -> None:
    """Check the two quotient identities needed for the Lean trace gate.

    These polynomial computations supply reproducible certificate targets;
    the Lean proof must still certify them independently.
    """
    prime, a, b = FIELD, WEIERSTRASS.a, WEIERSTRASS.b
    quotient = _PolynomialQuotient(prime, division_polynomial(5, a, b, prime))
    x = (0, 1)
    f = quotient.reduce((b, a, 0, 1))
    denominator = quotient.mul((4,), f)
    psi3 = quotient.reduce((-a * a, 12 * b, 6 * a, 0, 3))
    slope_numerator = quotient.reduce((a, 0, 3))
    # Independent binary powers in the 12-dimensional quotient ring.
    modulus = division_polynomial(5, a, b, prime)
    x_power = power_mod(x, prime * prime, modulus, prime)
    y_ratio = power_mod(f, (prime * prime - 1) // 2, modulus, prime)
    assert quotient.mul(denominator, x_power) == quotient.add(
        quotient.mul(x, denominator), quotient.neg(psi3)
    )
    assert quotient.mul(
        quotient.mul(denominator, denominator), y_ratio
    ) == quotient.add(
        quotient.mul((2,), quotient.mul(slope_numerator, psi3)),
        quotient.neg(quotient.mul(denominator, denominator)),
    )


def test_fast_quotient_reduction_matches_source_sweep() -> None:
    """The Newton route must agree with the source-shaped descending sweep."""
    random = Random(0x5C400F)
    prime = 1019
    modulus = tuple(random.randrange(prime) for _ in range(96)) + (1,)
    quotient = _PolynomialQuotient(prime, modulus)
    for width in (1, 2, 3, 17, 64, 96, 191, 105, 250):
        previous_length = len(quotient._reverse_inverse)
        inverse = quotient._inverse_reversed_modulus(width)
        assert len(inverse) == width
        assert len(quotient._reverse_inverse) == max(previous_length, width)
        product = multiply(tuple(reversed(quotient.modulus)), inverse, prime)
        assert tuple(
            product[index] if index < len(product) else 0 for index in range(width)
        ) == (1,) + (0,) * (width - 1)
    for length in (97, 191, 141, 192, 105, 250, 193):
        values = tuple(random.randrange(-prime, 2 * prime) for _ in range(length))
        assert quotient._reduce_fast(values) == quotient._reduce_schoolbook(values)
        assert quotient.reduce(values) == quotient._reduce_schoolbook(values)


@pytest.mark.parametrize("ell", (3, 5, 7))
def test_frobenius_half_exponent_matches_pair_power(ell: int) -> None:
    ring = _TorsionComponent(
        FIELD,
        WEIERSTRASS.a,
        WEIERSTRASS.b,
        division_polynomial(ell, WEIERSTRASS.a, WEIERSTRASS.b, FIELD),
    )
    first, second = ring.frobenius_points(FIELD)
    reference_first = (ring.power(ring.x, FIELD), ring.power(ring.y, FIELD), ring.one)
    reference_second = (
        ring.power(reference_first[0], FIELD),
        ring.power(reference_first[1], FIELD),
        ring.one,
    )
    assert first == reference_first
    assert second == reference_second


def test_frobenius_half_exponent_on_signed_component() -> None:
    ring = _TorsionComponent(1009, 2, 3, (-841, 1), (163,))
    first, second = ring.frobenius_points(1009)
    reference_first = (ring.power(ring.x, 1009), ring.power(ring.y, 1009), ring.one)
    reference_second = (
        ring.power(reference_first[0], 1009),
        ring.power(reference_first[1], 1009),
        ring.one,
    )
    assert first == reference_first
    assert second == reference_second
