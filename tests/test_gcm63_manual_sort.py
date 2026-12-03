"""Differential checks for Challenge 63's manual proof sorting route."""

from Python.Set8.gf128 import (
    factor_polynomial,
    linear_roots,
    poly,
    poly_multiply,
)
from Python.Set8.Solution8_63 import (
    KEY,
    NONCE,
    NonceReuseVictim,
    authentication_polynomial,
    attack,
)


def test_manual_and_library_factor_orders_agree() -> None:
    linear_a = (7, 1)
    linear_b = (9, 1)
    cubic_a = (1, 1, 0, 1)
    cubic_b = (1, 0, 1, 1)
    inputs = (
        (9, 0, 0),
        poly_multiply(linear_a, linear_b),
        poly_multiply(poly_multiply(linear_a, linear_a), linear_b),
        poly_multiply(cubic_a, cubic_b),
    )
    for value in inputs:
        manual = factor_polynomial(value, manual_sort=True)
        reference = factor_polynomial(value)
        assert manual == reference
        assert manual.reconstruct() == poly(value)
        assert linear_roots(value, manual_sort=True) == linear_roots(value)


def test_manual_and_library_roots_agree_on_challenge_transcript() -> None:
    victim = NonceReuseVictim(KEY, NONCE)
    aad = b"lesson=63"
    left = b"The first chosen plaintext spans exactly forty-eight bytes!!"[:48]
    right = b"A different chosen plaintext also spans forty-eight bytes!"[:48]
    equation = authentication_polynomial(
        victim.capture(left, aad), victim.capture(right, aad)
    )
    assert linear_roots(equation, manual_sort=True) == linear_roots(equation)

def test_manual_and_reference_attack_routes_agree() -> None:
    manual = attack(NonceReuseVictim(KEY, NONCE))
    reference = attack(NonceReuseVictim(KEY, NONCE), manual_controls=False)
    assert manual.recovered_key == reference.recovered_key
    assert manual.candidates == reference.candidates
    assert manual.source == reference.source
    assert manual.forged == reference.forged
