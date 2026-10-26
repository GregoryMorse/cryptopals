"""Power-domain checks must fail before arithmetic, rather than hang."""

import pytest

from Python.Set8 import division_polynomials
from Python.Set8.schoof import _TorsionRing


def forbidden_arithmetic(*args):
    raise AssertionError("power evaluated arithmetic outside its input domain")


@pytest.mark.parametrize("exponent", [-1, -(2**512)])
def test_reference_power_rejects_negative_before_arithmetic(monkeypatch, exponent):
    monkeypatch.setattr(division_polynomials, "multiply", forbidden_arithmetic)
    monkeypatch.setattr(division_polynomials, "divide", forbidden_arithmetic)
    with pytest.raises(ValueError, match="nonnegative"):
        division_polynomials.power_mod((2, 3), exponent, (1,), 257)


@pytest.mark.parametrize("exponent", [-1, -(2**512)])
def test_pair_power_rejects_negative_before_arithmetic(monkeypatch, exponent):
    ring = _TorsionRing(257, 2, 3, (1, 0, 1))
    monkeypatch.setattr(ring, "mul", forbidden_arithmetic)
    with pytest.raises(ValueError, match="nonnegative"):
        ring.power(((2, 3), (4,)), exponent)


def test_zero_reference_preserves_identity_without_arithmetic(monkeypatch):
    monkeypatch.setattr(division_polynomials, "multiply", forbidden_arithmetic)
    monkeypatch.setattr(division_polynomials, "divide", forbidden_arithmetic)
    assert division_polynomials.power_mod((2, 3), 0, (1,), 257) == (1,)


def test_zero_pair_power_preserves_identity_without_arithmetic(monkeypatch):
    ring = _TorsionRing(257, 2, 3, (1, 0, 1))
    monkeypatch.setattr(ring, "mul", forbidden_arithmetic)
    assert ring.power(((2, 3), (4,)), 0) == ring.one
