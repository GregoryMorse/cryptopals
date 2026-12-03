"""Differential checks for Challenge 63's manual proof sorting route."""

from Python.Set8.gcm import _increment32, authentication_key, ghash, length_block
from Python.Set8.gf128 import (
    block_to_field,
    factor_polynomial,
    field_to_block,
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
    left_packet, right_packet = victim.capture(left, aad), victim.capture(right, aad)
    equation = authentication_polynomial(left_packet, right_packet)
    assert equation == authentication_polynomial(
        left_packet, right_packet, manual_controls=False
    )
    assert linear_roots(equation, manual_sort=True) == linear_roots(equation)

def test_manual_and_reference_attack_routes_agree() -> None:
    manual = attack(NonceReuseVictim(KEY, NONCE))
    reference = attack(NonceReuseVictim(KEY, NONCE), manual_controls=False)
    assert manual.recovered_key == reference.recovered_key
    assert manual.candidates == reference.candidates
    assert manual.source == reference.source
    assert manual.forged == reference.forged


def test_manual_and_reference_ghash_formatting_agree() -> None:
    h = authentication_key(KEY, manual=True)
    aad = b"lesson=63"
    for size in (0, 1, 15, 16, 17, 48):
        ciphertext = bytes(range(size))
        assert ghash(h, aad, ciphertext) == ghash(
            h, aad, ciphertext, manual_controls=False
        )
        assert length_block(len(aad), size, manual=True) == length_block(
            len(aad), size
        )
    assert length_block((1 << 61) - 1, 0, manual=True) == length_block(
        (1 << 61) - 1, 0
    )


def test_manual_and_reference_field_byte_encoding_agree() -> None:
    for value in (0, 1, (1 << 128) - 1, 0x9E1B13854681F2F641DAF1E1ECDC8563):
        manual = field_to_block(value)
        reference = field_to_block(value, manual_controls=False)
        assert manual == reference
        assert block_to_field(manual) == value
        assert block_to_field(manual, manual_controls=False) == value


def test_manual_and_reference_counter_increment_agree_at_carry_boundaries() -> None:
    prefix = bytes(range(12))
    for suffix in (b"\0\0\0\1", b"\0\0\0\xff", b"\xff\xff\xff\xff"):
        counter = prefix + suffix
        assert _increment32(counter) == _increment32(counter, manual_controls=False)
        assert _increment32(counter)[:12] == prefix
