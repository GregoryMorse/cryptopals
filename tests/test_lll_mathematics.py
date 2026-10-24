"""Mathematical edge cases for canonical rationals and exact LLL decisions."""

from fractions import Fraction

import pytest

from Python.Set8.lattice import (
    gram_schmidt,
    is_lll_reduced,
    lll_reduce,
    nearest_integer,
)
from Python.Set8.rational import Rational


def test_canonical_rationals_cover_negative_denominators_and_zero():
    for n in range(-16, 17):
        for d in range(-9, 10):
            if not d:
                continue
            actual, expected = Rational(n, d), Fraction(n, d)
            assert (actual.numerator, actual.denominator) == (
                expected.numerator,
                expected.denominator,
            )
            assert Rational(actual.numerator, actual.denominator) == actual


def test_nearest_integer_is_closest_and_breaks_signed_ties_away_from_zero():
    for n in range(-64, 65):
        for d in range(1, 14):
            value = Rational(n, d)
            rounded = nearest_integer(value)
            error = abs(value - rounded)
            assert error <= Rational(1, 2)
            assert nearest_integer(-value) == -rounded
            assert all(error <= abs(value - k) for k in range(rounded - 2, rounded + 3))
    for k in range(25):
        assert nearest_integer(Rational(2 * k + 1, 2)) == k + 1
        assert nearest_integer(Rational(-2 * k - 1, 2)) == -k - 1


def test_exact_projection_uses_the_original_vector_and_has_orthogonal_residuals():
    basis = [[1, 1, 1], [-1, 0, 2], [3, 5, 6]]
    orthogonal, mu, norms = gram_schmidt(basis, manual=True)
    for i, vector in enumerate(basis):
        assert norms[i] > 0
        for j in range(i):
            assert (
                sum(a * b for a, b in zip(orthogonal[i], orthogonal[j], strict=True))
                == 0
            )
        for column, value in enumerate(vector):
            assert (
                orthogonal[i][column]
                + sum(mu[i][j] * orthogonal[j][column] for j in range(i))
                == value
            )


def test_manual_and_reference_lll_have_identical_decisions_and_preserve_the_input():
    basis = [[1, 1, 1], [-1, 0, 2], [3, 5, 6]]
    original = [row[:] for row in basis]
    manual_steps, reference_steps = [], []
    manual = lll_reduce(basis, trace=manual_steps.append, manual=True)
    reference = lll_reduce(basis, trace=reference_steps.append)
    assert manual == reference and manual_steps == reference_steps
    assert basis == original
    assert is_lll_reduced(manual, manual=True)


@pytest.mark.parametrize("basis", [[], [[]], [[1, 2], [1]], [[0, 0]], [[1, 2], [2, 4]]])
def test_invalid_matrix_rejected_in_both_routes(basis):
    for manual in (False, True):
        with pytest.raises(ValueError):
            lll_reduce(basis, manual=manual)


def test_zero_denominators_and_zero_divisors_rejected():
    with pytest.raises(ZeroDivisionError):
        Rational(1, 0)
    with pytest.raises(ZeroDivisionError):
        Rational(1, 2) / Rational(0)
