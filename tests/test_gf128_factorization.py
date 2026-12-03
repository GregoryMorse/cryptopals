"""Full finite-field factorization, beyond the linear roots needed by GCM."""

from random import Random

import pytest

from Python.Set8.gf128 import (
    PolynomialFactor,
    PolynomialFactorization,
    certifies_factorization,
    cubic_exponent,
    distinct_degree_factorization,
    factor_polynomial,
    inverse,
    is_irreducible,
    linear_roots,
    multiply,
    poly,
    poly_add,
    poly_divmod,
    poly_gcd,
    poly_multiply,
    poly_powmod,
    square_free_decomposition,
    square_free_part,
)


@pytest.mark.parametrize("degree", range(5))
def test_cubic_exponent_alternating_bits(degree: int) -> None:
    assert cubic_exponent(degree) == ((1 << (128 * degree)) - 1) // 3


def test_cubic_exponent_rejects_negative_degree() -> None:
    with pytest.raises(ValueError, match="nonnegative"):
        cubic_exponent(-1)


def product(*factors):
    result = (1,)
    for factor in factors:
        result = poly_multiply(result, factor)
    return result


def test_manual_rabin_targets_match_set_reference() -> None:
    candidates = (
        (7, 1),
        (7, 1, 1),
        product((7, 1), (9, 1)),
        (1, 1, 0, 1),
    )
    for value in candidates:
        assert is_irreducible(value, manual_controls=True) == is_irreducible(value)


@pytest.mark.parametrize("multiplicity", (2, 3, 4, 6, 7))
def test_square_free_radical_retains_each_factor_once(multiplicity):
    linear = (0x1234, 1)
    polynomial = product(*(linear for _ in range(multiplicity)))
    assert square_free_part(polynomial) == linear
    assert square_free_decomposition(polynomial) == (
        PolynomialFactor(linear, multiplicity),
    )


def test_full_factorization_preserves_nonlinear_factors_scalar_and_multiplicities():
    trace_one = 1 << 127
    term, trace = trace_one, 0
    for _ in range(128):
        trace ^= term
        term = multiply(term, term)
    assert trace == 1
    # In characteristic two, X²+X+a is irreducible iff Tr(a)=1.
    first = (trace_one, 1, 1)
    second = (trace_one ^ 1, 1, 1)
    linear = (7, 1)
    assert is_irreducible(first) and is_irreducible(second)
    polynomial = product((5,), linear, linear, linear, first, first, second)
    result = factor_polynomial(polynomial)
    assert result.leading_coefficient == 5
    assert result.factors == (
        PolynomialFactor(linear, 3),
        PolynomialFactor(first, 2),
        PolynomialFactor(second, 1),
    )
    assert result.reconstruct() == polynomial
    assert linear_roots(polynomial) == (7,)
    assert distinct_degree_factorization(product(linear, first, second)) == (
        (linear, 1),
        (product(first, second), 2),
    )


def test_factorization_handles_units_and_rejects_unconstrained_zero():
    result = factor_polynomial((9, 0, 0))
    assert result.leading_coefficient == 9
    assert result.factors == ()
    assert result.reconstruct() == (9,)
    with pytest.raises(ValueError, match="every field element"):
        factor_polynomial((0, 0))
    with pytest.raises(ValueError, match="square-free"):
        distinct_degree_factorization((1, 0, 1))


def test_factor_certificate_rejects_malformed_lists_with_correct_product():
    linear = (7, 1)
    valid = PolynomialFactorization(1, (PolynomialFactor(linear, 1),))
    zero_multiplicity = PolynomialFactorization(
        1, (PolynomialFactor(linear, 1), PolynomialFactor((9, 1), 0))
    )
    trailing_zero = PolynomialFactorization(1, (PolynomialFactor((7, 1, 0), 1),))
    reducible = PolynomialFactorization(
        1, (PolynomialFactor(product((7, 1), (9, 1)), 1),)
    )
    reciprocal = inverse(2)
    nonmonic = PolynomialFactorization(
        1,
        (
            PolynomialFactor((multiply(7, 2), 2), 1),
            PolynomialFactor((multiply(9, reciprocal), reciprocal), 1),
        ),
    )
    assert certifies_factorization(linear, valid)
    assert zero_multiplicity.reconstruct() == linear
    assert trailing_zero.reconstruct() == linear
    assert not certifies_factorization(linear, zero_multiplicity)
    assert not certifies_factorization(linear, trailing_zero)
    assert not certifies_factorization(product((7, 1), (9, 1)), reducible)
    assert nonmonic.reconstruct() == product((7, 1), (9, 1))
    assert not certifies_factorization(product((7, 1), (9, 1)), nonmonic)


def test_factor_certificate_rejects_oversized_multiplicity_before_reconstruction():
    linear = (7, 1)
    oversized = PolynomialFactorization(
        1, (PolynomialFactor(linear, 10**30),)
    )
    assert not certifies_factorization(linear, oversized)
    assert not certifies_factorization(
        linear, PolynomialFactorization(1, (PolynomialFactor((7, 0, 1), 10**30),))
    )
    assert not certifies_factorization(
        linear, PolynomialFactorization(1, (PolynomialFactor((1,), 10**30),))
    )


def test_polynomial_exponent_contract_and_zero_quotient_ring():
    with pytest.raises(ValueError, match="nonnegative"):
        poly_powmod((0, 1), -1, (1, 1))
    with pytest.raises(ZeroDivisionError):
        poly_powmod((0, 1), 0, ())
    assert poly_powmod((0, 1), 0, (1,)) == ()


def test_equal_degree_factorization_of_two_cubics():
    # Both GF(2) cubics stay irreducible in GF(2^128), since gcd(3, 128)=1.
    first = (1, 1, 0, 1)
    second = (1, 0, 1, 1)
    assert is_irreducible(first) and is_irreducible(second)
    result = factor_polynomial(product(first, second))
    assert result.factors == (
        PolynomialFactor(second, 1),
        PolynomialFactor(first, 1),
    )


def test_noncanonical_polynomial_operands_are_normalized():
    assert poly_divmod((1, 0), (1, 0)) == ((1,), ())
    assert poly_gcd((0, 0), (1, 0)) == (1,)
    assert poly_powmod((0, 1), 0, (1, 0)) == ()


def test_divmod_euclidean_identity_for_full_width_coefficients():
    random = Random(0x6363)

    def random_polynomial(degree):
        coefficients = tuple(random.getrandbits(128) for _ in range(degree))
        return coefficients + (random.getrandbits(128) | 1,)

    for dividend_degree in range(8):
        for divisor_degree in range(dividend_degree + 2):
            dividend = random_polynomial(dividend_degree)
            divisor = random_polynomial(divisor_degree)
            quotient, remainder = poly_divmod(dividend, divisor)
            reconstructed = poly_add(poly_multiply(quotient, divisor), remainder)
            assert reconstructed == poly(dividend)
            assert len(remainder) < len(divisor)


def test_monic_gcd_recovers_shared_full_width_factor():
    random = Random(0x6364)
    for degree in range(8):
        shared = tuple(random.getrandbits(128) for _ in range(degree)) + (1,)
        left = poly_multiply(shared, (1, 1))
        right = poly_multiply(shared, (2, 1))
        assert poly_gcd(left, right) == shared
