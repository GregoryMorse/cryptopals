"""Exact integer-root boundaries and manual numerical-helper routing."""

from math import isqrt
from unittest.mock import patch

import pytest

from Python.Set8 import number_theory as arithmetic


def test_manual_root_dense_and_large_square_boundaries():
    cases = list(range(4097))
    for root in (2**16 - 1, 2**31 - 1, 2**64 + 1, 2**128 - 1, 2**256 + 123):
        cases.extend((root * root - 1, root * root, root * root + 1))
    for value in cases:
        result = arithmetic.integer_sqrt_manual(value)
        assert result == isqrt(value)
        assert result * result <= value < (result + 1) * (result + 1)


def test_manual_root_rejects_negative_input():
    with pytest.raises(ValueError, match="nonnegative"):
        arithmetic.integer_sqrt_manual(-1)


@pytest.mark.parametrize(
    "base,prime,order", [(2, 101, 100), (2, 7, 3), (2, 3, 2), (1, 101, 1)]
)
def test_manual_group_width_uses_only_integer_arithmetic(base, prime, order):
    for exponent in {0, min(1, order - 1), order - 1}:
        target = pow(base, exponent, prime)
        assert arithmetic.baby_step_giant_step(base, target, order, prime) == exponent
        with patch.object(
            arithmetic,
            "isqrt",
            side_effect=AssertionError("native root on manual route"),
        ):
            assert (
                arithmetic.baby_step_giant_step(base, target, order, prime, manual=True)
                == exponent
            )


def test_curve_helper_reuses_the_shared_manual_root():
    from Python.Set8.ec_bounded_log import integer_sqrt_manual

    assert integer_sqrt_manual is arithmetic.integer_sqrt_manual
