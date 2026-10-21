"""Fixed XOR contracts and independent checks of the film's worked examples."""

import random
from dataclasses import replace

import pytest

from manimext.delivery import upload_fields
from manimext.plan import load_plan
from manimext.source import region
from Python.Set1.Solution1_2 import (
    EXPECTED_HEX,
    LEFT_HEX,
    RIGHT_HEX,
    challenge2,
    encode_hex_manual,
    fixed_xor,
    xor_hex,
    xor_hex_manual,
)
from VideoPlan.Examples1_2 import add_with_carry, extract_bits, rotate_left


def test_official_vector_and_text_interpretation():
    assert len(bytes.fromhex(LEFT_HEX)) == len(bytes.fromhex(RIGHT_HEX)) == 18
    assert xor_hex(LEFT_HEX, RIGHT_HEX) == EXPECTED_HEX
    assert xor_hex_manual(LEFT_HEX, RIGHT_HEX) == EXPECTED_HEX
    assert xor_hex(LEFT_HEX.upper(), RIGHT_HEX.upper()) == EXPECTED_HEX
    assert xor_hex_manual(LEFT_HEX.upper(), RIGHT_HEX.upper()) == EXPECTED_HEX
    assert bytes.fromhex(EXPECTED_HEX) == b"the kid don't play"
    assert challenge2()
    assert xor_hex("", "") == ""
    assert xor_hex_manual("", "") == ""


def test_every_byte_pair_against_modulo_two_columns():
    for a in range(256):
        for b in range(256):
            expected = sum((((a >> p) % 2 + (b >> p) % 2) % 2) * 2**p for p in range(8))
            assert fixed_xor(bytes([a]), bytes([b])) == bytes([expected])


def test_buffer_invariants_and_arbitrary_binary():
    rng = random.Random(2)
    for length in range(514):
        a, b = rng.randbytes(length), rng.randbytes(length)
        originals = (a, b)
        result = fixed_xor(a, b)
        assert len(result) == length
        assert fixed_xor(result, b) == a
        assert fixed_xor(a, b) == fixed_xor(b, a)
        assert fixed_xor(a, a) == bytes(length)
        assert (a, b) == originals
        assert encode_hex_manual(result) == result.hex()
        assert xor_hex_manual(a.hex(), b.hex()) == result.hex()
        assert xor_hex_manual(a.hex().upper(), b.hex().upper()) == result.hex()
    assert encode_hex_manual(bytes(range(256))) == bytes(range(256)).hex()


@pytest.mark.parametrize("a,b", [(b"x", b""), (b"", b"x"), (b"ab", b"xyz")])
def test_length_mismatch_is_never_truncated(a, b):
    with pytest.raises(ValueError):
        fixed_xor(a, b)
    with pytest.raises(ValueError):
        xor_hex_manual(a.hex(), b.hex())


@pytest.mark.parametrize("text", ["0", "gg", "0x00", "00 01", "４９", "\n", "  "])
def test_malformed_hex_rejected_at_either_boundary(text):
    with pytest.raises(ValueError):
        xor_hex(text, "00")
    with pytest.raises(ValueError):
        xor_hex("00", text)
    with pytest.raises(ValueError):
        xor_hex_manual(text, "00")
    with pytest.raises(ValueError):
        xor_hex_manual("00", text)


def test_rotations_against_string_rotation_all_bytes_and_counts():
    for value in range(256):
        bits = f"{value:08b}"
        for count in range(-16, 25):
            r = count % 8
            expected = int(bits[r:] + bits[:r], 2)
            assert rotate_left(value, count) == expected
            assert rotate_left(rotate_left(value, count), -count) == value
    assert rotate_left(0x96, 3) == 0xB4
    assert rotate_left(0x196, 0) == 0x96
    with pytest.raises(ValueError):
        rotate_left(0, 0, 0)


def test_extraction_against_binary_slices_and_legacy_erratum():
    for value in range(256):
        bits = f"{value:08b}"
        for offset in range(9):
            for width in range(9 - offset):
                selected = bits[8 - offset - width : 8 - offset]
                assert extract_bits(value, offset, width) == int(selected or "0", 2)
    # Legacy offset counted from the MSB: w=8, q=2, n=3, thus p=3.
    assert extract_bits(182, 3, 3) == 6
    assert (182 & ((1 << (3 + 2)) - 1)) >> (8 - 3 - 2) == 2


def test_half_adder_and_unsigned_carry_all_bytes():
    for a in range(256):
        for b in range(256):
            assert (a ^ b) + 2 * (a & b) == a + b
            result, carry = add_with_carry(a, b)
            assert result + 256 * carry == a + b
            if not a & b:
                assert a | b == a ^ b == a + b
    assert add_with_carry(255, 1) == (0, True)


def test_signed_and_single_bit_demonstrations():
    assert ~5 == -6 and (~5) & 255 == 250 and -3 >> 1 == -2
    assert (10 | 4, 10 & ~4, 10 ^ 4, (10 >> 2) & 1) == (14, 10, 14, 0)
    assert (13 << 2, 13 >> 2, 13 & 3) == (52, 3, 1)


def test_plan_covers_real_source_and_youtube_fields():
    plan = load_plan("1.2")
    assert plan.duration == 952
    assert plan.links["previous_video"].endswith("T0Yp43G-2Ug")
    assert plan.source_file == "VideoPlan/Scenes1_2.py"
    fields = upload_fields(plan)
    assert "15:28 Small solution." in fields["description"]
    for key, visual in plan.visuals.items():
        if "steps" not in visual:
            continue
        cue = next(cue for cue in plan.cues if cue.key == key)
        assert visual["terminal_at"] < cue.duration - 0.4
        for step in visual["steps"]:
            assert step["at"] < visual["terminal_at"]
            assert region(plan.root / step["source"], step["region"])
    assert (
        replace(plan, artifact_stem="CustomFilm").artifacts["video"] == "CustomFilm.mp4"
    )
