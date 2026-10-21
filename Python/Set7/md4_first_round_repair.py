"""Handwritten four-word first-round repair used by Wang/Naito modification."""

from Python.Set7.md4_collision import MD4

_SHIFTS = (3, 7, 11, 19)
_INITIAL = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)


def _words(block: bytes) -> list[int]:
    if len(block) != 64:
        raise ValueError("MD4 repair needs one 64-byte block")
    return [
        sum(block[4 * i + offset] << (8 * offset) for offset in range(4))
        for i in range(16)
    ]


def _first_round(words: list[int], steps: int) -> tuple[int, int, int, int]:
    state = _INITIAL
    for index in range(steps):
        a, b, c, d = state
        output = MD4.round1Operation(a, b, c, d, words[index], _SHIFTS[index % 4])
        state = (d, output, b, c)
    return state


def _first_round_outputs(words: list[int]) -> tuple[int, ...]:
    state = _INITIAL
    outputs = []
    for index, word in enumerate(words):
        a, b, c, d = state
        output = MD4.round1Operation(a, b, c, d, word, _SHIFTS[index % 4])
        outputs.append(output)
        state = (d, output, b, c)
    return tuple(outputs)


def repair_after_word(block: bytes, start: int, new_word: int) -> bytes:
    """Replace m_start and restore the next four outputs and later round-one state."""
    if not 0 <= start <= 11:
        raise ValueError("Four following repair words require start in 0..11")
    if not 0 <= new_word < 1 << 32:
        raise ValueError("MD4 message words must be 32-bit unsigned integers")
    original = _words(block)
    targets = _first_round_outputs(original)
    modified = original.copy()
    modified[start] = new_word
    for index in range(start + 1, start + 5):
        a, b, c, d = _first_round(modified, index)
        modified[index] = MD4.unround1Operation(
            a, b, c, d, targets[index], _SHIFTS[index % 4]
        )
    output = bytearray(64)
    for index, word in enumerate(modified):
        for offset in range(4):
            output[4 * index + offset] = (word >> (8 * offset)) & 255
    return bytes(output)


_SECOND_SHIFTS = (3, 5, 9, 13)


def _second_round_prefix(words: list[int], steps: int) -> tuple[int, int, int, int]:
    state = _first_round(words, 16)
    for index in range(steps):
        a, b, c, d = state
        majority = (b & c) | (b & d) | (c & d)
        shift = _SECOND_SHIFTS[index % 4]
        word_index = 4 * (index % 4) + index // 4
        value = (a + majority + words[word_index] + 0x5A827999) & 0xFFFFFFFF
        output = ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF
        state = (d, output, b, c)
    return state


def first_three_second_round_outputs(block: bytes) -> tuple[int, int, int]:
    """Replay a5, d5 and c5 with explicit MD4 arithmetic."""
    words = _words(block)
    return tuple(_second_round_prefix(words, index + 1)[1] for index in range(3))


def round_two_b5(block: bytes) -> int:
    """Replay b5 from m12 after the a5, d5 and c5 steps."""
    return _second_round_prefix(_words(block), 4)[1]


def correct_b5_bit_with_m10(block: bytes, output_bit: int) -> bytes:
    """Apply the guarded m10/m12/m14 correction for b5 bit 28 or 31.

    This is the branch used by the Wang/Naito generator. The four selector
    guards are necessary: without them, the three word edits need not rejoin
    the first-round state.
    """
    if output_bit not in (28, 31):
        raise ValueError("The m10 correction targets b5 bit 28 or 31")
    original = _words(block)
    steps = _first_round_outputs(original)
    mask = 1 << (output_bit - 13)
    if not (
        steps[10] & mask == 0
        and (steps[9] ^ steps[8]) & mask == 0
        and steps[11] & mask
        and steps[12] & mask
    ):
        raise ValueError("The m10 correction requires the c3/d3/a3/b3/a4 guards")
    modified = original.copy()
    modified[10] = (modified[10] + (1 << (output_bit - 24))) & 0xFFFFFFFF
    modified[12] = (modified[12] - mask) & 0xFFFFFFFF
    modified[14] = (modified[14] - mask) & 0xFFFFFFFF
    replay = _first_round_outputs(modified)
    if replay[10] != (steps[10] + mask) & 0xFFFFFFFF or replay[11:] != steps[11:]:
        raise AssertionError("The m10 correction did not rejoin round one")
    if _second_round_prefix(modified, 3) != _second_round_prefix(original, 3):
        raise AssertionError("The m10 correction changed a5, d5, or c5")
    if (
        (_second_round_prefix(modified, 4)[1] ^ _second_round_prefix(original, 4)[1])
        & (1 << output_bit)
    ) == 0:
        raise AssertionError("The m10 correction did not flip the target b5 bit")
    return bytes(
        (word >> (8 * offset)) & 255 for word in modified for offset in range(4)
    )


def correct_b5_high_bit_with_m10(block: bytes) -> bytes:
    """Apply the production m10 correction for zero-based b5 bit 31."""
    return correct_b5_bit_with_m10(block, 31)


def correct_b5_bit29_with_m11(block: bytes) -> bytes:
    """Apply the production m11/m12/m15 bit-29 correction when it rejoins.

    The c3=1 and d3=0 bits are required in addition to the three bits in
    the older production comment. Together they make the a4 choice term
    increase by exactly the compensating 2^16.
    """
    original = _words(block)
    steps = _first_round_outputs(original)
    mask = 1 << 16
    if (
        steps[11] & mask
        or steps[12] & mask
        or not steps[13] & mask
        or not steps[10] & mask
        or steps[9] & mask
    ):
        raise ValueError("The m11 correction requires the c3/d3/b3/a4/d4 guards")
    modified = original.copy()
    modified[11] = (modified[11] + (1 << 29)) & 0xFFFFFFFF
    modified[12] = (modified[12] - mask) & 0xFFFFFFFF
    modified[15] = (modified[15] - mask) & 0xFFFFFFFF
    replay = _first_round_outputs(modified)
    if replay[11] != (steps[11] + mask) & 0xFFFFFFFF or replay[12:] != steps[12:]:
        raise ValueError("The m11 correction did not rejoin round one")
    if _second_round_prefix(modified, 3) != _second_round_prefix(original, 3):
        raise ValueError("The m11 correction changed a5, d5, or c5")
    if (
        (_second_round_prefix(modified, 4)[1] ^ _second_round_prefix(original, 4)[1])
        & (1 << 29)
    ) == 0:
        raise ValueError("The m11 correction did not flip b5 bit 29")
    return bytes(
        (word >> (8 * offset)) & 255 for word in modified for offset in range(4)
    )


def round_two_a6(block: bytes) -> int:
    """Replay a6, the first second-round step that reads m1."""
    return _second_round_prefix(_words(block), 5)[1]


def round_two_d6(block: bytes) -> int:
    """Replay d6, the second-round step that reads m5."""
    return _second_round_prefix(_words(block), 6)[1]


def round_two_c6(block: bytes) -> int:
    """Replay c6, the second-round step that reads m9."""
    return _second_round_prefix(_words(block), 7)[1]


def _repair_skipped_word(block: bytes, start: int, new_word: int) -> bytes:
    """Change m_start; restore start+1,+2,+4 while checking skipped +3."""
    if start not in (1, 5, 9):
        raise ValueError("Naito's skipped-word repairs start at m1, m5 or m9")
    if not 0 <= new_word < 1 << 32:
        raise ValueError("MD4 message words must be 32-bit unsigned integers")
    original = _words(block)
    targets = _first_round_outputs(original)
    modified = original.copy()
    modified[start] = new_word
    for index in (start + 1, start + 2):
        modified[index] = MD4.unround1Operation(
            *_first_round(modified, index), targets[index], _SHIFTS[index % 4]
        )
    if _first_round(modified, start + 4)[1] != targets[start + 3]:
        raise ValueError(f"The m{start} correction changes the skipped output")
    modified[start + 4] = MD4.unround1Operation(
        *_first_round(modified, start + 4),
        targets[start + 4],
        _SHIFTS[(start + 4) % 4],
    )
    if _first_round(modified, 16) != _first_round(original, 16):
        raise AssertionError("The skipped-word repair failed to rejoin round one")
    second_count = (1, 5, 9).index(start) + 4
    if _second_round_prefix(modified, second_count) != _second_round_prefix(
        original, second_count
    ):
        raise AssertionError(
            "The skipped-word repair changed the earlier round-two state"
        )
    return bytes(
        (word >> (8 * offset)) & 255 for word in modified for offset in range(4)
    )


def repair_m1_for_a6(block: bytes, new_m1: int) -> bytes:
    """Change m1 and repair m2/m3/m5 while checking the intervening a2."""
    return _repair_skipped_word(block, 1, new_m1)


def repair_m5_for_d6(block: bytes, new_m5: int) -> bytes:
    """Change m5 and repair m6/m7/m9 while checking the intervening a3."""
    return _repair_skipped_word(block, 5, new_m5)


def repair_m9_for_c6(block: bytes, new_m9: int) -> bytes:
    """Change m9 and repair m10/m11/m13 while checking a4."""
    return _repair_skipped_word(block, 9, new_m9)


def force_a6(block: bytes, target: int) -> bytes:
    """Invert the a6 step through m1, subject to the checked a2 condition."""
    if not 0 <= target < 1 << 32:
        raise ValueError("MD4 target must be a 32-bit unsigned integer")
    before = _second_round_prefix(_words(block), 4)
    a, b, c, d = before
    majority = (b & c) | (b & d) | (c & d)
    preimage = ((target >> 3) | (target << 29)) & 0xFFFFFFFF
    new_m1 = (preimage - a - majority - 0x5A827999) & 0xFFFFFFFF
    candidate = repair_m1_for_a6(block, new_m1)
    if round_two_a6(candidate) != target:
        raise AssertionError("The repaired m1 failed to reach the requested a6")
    return candidate


def force_d6(block: bytes, target: int) -> bytes:
    """Invert the d6 step through m5, subject to the checked a3 condition."""
    if not 0 <= target < 1 << 32:
        raise ValueError("MD4 target must be a 32-bit unsigned integer")
    a, b, c, d = _second_round_prefix(_words(block), 5)
    majority = (b & c) | (b & d) | (c & d)
    preimage = ((target >> 5) | (target << 27)) & 0xFFFFFFFF
    new_m5 = (preimage - a - majority - 0x5A827999) & 0xFFFFFFFF
    candidate = repair_m5_for_d6(block, new_m5)
    if round_two_d6(candidate) != target:
        raise AssertionError("The repaired m5 failed to reach the requested d6")
    return candidate


def force_c6(block: bytes, target: int) -> bytes:
    """Invert c6 through m9, subject to the checked a4 condition."""
    if not 0 <= target < 1 << 32:
        raise ValueError("MD4 target must be a 32-bit unsigned integer")
    a, b, c, d = _second_round_prefix(_words(block), 6)
    majority = (b & c) | (b & d) | (c & d)
    preimage = ((target >> 9) | (target << 23)) & 0xFFFFFFFF
    new_m9 = (preimage - a - majority - 0x5A827999) & 0xFFFFFFFF
    candidate = repair_m9_for_c6(block, new_m9)
    if round_two_c6(candidate) != target:
        raise AssertionError("The repaired m9 failed to reach the requested c6")
    return candidate


def naito_a6_bit_correction(block: bytes, output_bit: int) -> bytes:
    """Apply Naito's signed m1 update for an a6 high bit, then repair m2/m3/m5.

    The b1 bit condition prevents the one-bit d1 change from affecting a2.
    The resulting a6 change may include carry bits, so callers must replay a6.
    """
    if output_bit not in (28, 29, 31):
        raise ValueError("Naito's a6 correction uses output bits 28, 29 or 31")
    original = _words(block)
    first = _first_round_outputs(original)
    d1_mask = 1 << ((output_bit + 4) % 32)
    if not first[3] & d1_mask:
        raise ValueError("The b1 bit condition does not protect a2")
    delta = 1 << (output_bit - 3)
    new_m1 = (
        original[1] - delta if first[1] & d1_mask else original[1] + delta
    ) & 0xFFFFFFFF
    return repair_m1_for_a6(block, new_m1)


def naito_d6_bit_correction(block: bytes) -> bytes:
    """Use Naito's signed m5 ±2^23 update, then repair m6/m7/m9.

    The b2 bit-30 shield keeps a3 unchanged. The d6 output may carry into
    other bits, so callers must replay the target condition after correction.
    """
    original = _words(block)
    first = _first_round_outputs(original)
    if not first[7] & (1 << 30):
        raise ValueError("The b2 bit condition does not protect a3")
    delta = 1 << 23
    new_m5 = (
        original[5] - delta if first[5] & (1 << 30) else original[5] + delta
    ) & 0xFFFFFFFF
    return repair_m5_for_d6(block, new_m5)


def naito_c6_bit_correction(block: bytes, output_bit: int) -> bytes:
    """Apply Naito's signed m9 update for c6 bits 28/29, with b3 shielding."""
    if output_bit not in (28, 29):
        raise ValueError("The skipped-m12 c6 correction uses bits 28 or 29")
    original = _words(block)
    first = _first_round_outputs(original)
    d3_bit = output_bit - 2
    if not first[11] & (1 << d3_bit):
        raise ValueError("The b3 bit condition does not protect a4")
    delta = 1 << (output_bit - 9)
    new_m9 = (
        original[9] - delta if first[9] & (1 << d3_bit) else original[9] + delta
    ) & 0xFFFFFFFF
    return repair_m9_for_c6(block, new_m9)


def naito_c6_bit32_correction(block: bytes) -> bytes:
    """Apply the distinct m6/m9/m10 internal collision for c6 bit 32.

    Naito's prepared first-round path has c2[22] = b2[22] = a3[22] = 0
    and d2[22] = a2[22] (zero-based indices). Under these guards, the
    combined updates leave every first-round output after c2 unchanged.
    The c6 high bit must flip; replay checks this implementation invariant.
    Modular carries may affect other c6 bits.
    """
    original = _words(block)
    targets = _first_round_outputs(original)
    bit = 1 << 22
    if (targets[6] | targets[7] | targets[8]) & bit:
        raise ValueError("The c2/b2/a3 bit-22 protection conditions are absent")
    if (targets[5] & bit) != (targets[4] & bit):
        raise ValueError("The d2/a2 bit-22 equality condition is absent")
    before_d6 = _second_round_prefix(original, 6)
    if (_second_round_prefix(original, 7)[1] ^ before_d6[1]) & (1 << 31):
        raise ValueError("The c6 bit-32 condition already holds")
    modified = original.copy()
    modified[6] = (modified[6] + (1 << 11)) & 0xFFFFFFFF
    modified[9] = (modified[9] - bit) & 0xFFFFFFFF
    modified[10] = (modified[10] - bit) & 0xFFFFFFFF
    outputs = _first_round_outputs(modified)
    if outputs[6] ^ targets[6] != bit or outputs[7:] != targets[7:]:
        raise AssertionError("The c6 bit-32 compensation did not rejoin round one")
    if _second_round_prefix(modified, 6) != before_d6:
        raise AssertionError("The c6 bit-32 correction changed the prior second round")
    if not (_second_round_prefix(modified, 7)[1] ^ before_d6[1]) & (1 << 31):
        raise AssertionError("The c6 bit-32 update did not flip the required bit")
    return bytes(
        (word >> (8 * offset)) & 255 for word in modified for offset in range(4)
    )


def naito_c5_bit29_correction(block: bytes) -> bytes:
    """Correct paper bit 29 of c5 with the guarded single-word m14 edit.

    The four bit-19 shields keep b4, a5, and d5 unchanged. The m14 bit-8
    increment then flips zero-based c5 bit 28 without a carry assumption.
    """
    original = _words(block)
    first = _first_round_outputs(original)
    bit = 1 << 19
    target = 1 << 28
    if first[14] & bit:
        raise ValueError("The c4 bit-19 zero guard is absent")
    if (first[13] & bit) != (first[12] & bit):
        raise ValueError("The d4/a4 bit-19 equality guard is absent")
    if (first[15] & bit) != (first[13] & bit):
        raise ValueError("The b4/d4 bit-19 equality guard is absent")
    before_a5 = _second_round_prefix(original, 1)[1]
    before_d5 = _second_round_prefix(original, 2)[1]
    before_c5 = _second_round_prefix(original, 3)[1]
    if (before_a5 & bit) != (first[15] & bit):
        raise ValueError("The a5/b4 bit-19 equality guard is absent")
    if not (before_c5 ^ before_d5) & target:
        raise ValueError("The c5 bit-29 condition already holds")
    modified = original.copy()
    modified[14] = (modified[14] + (1 << 8)) & 0xFFFFFFFF
    after_first = _first_round_outputs(modified)
    if (
        after_first[:14] != first[:14]
        or after_first[14] ^ first[14] != bit
        or after_first[15] != first[15]
    ):
        raise AssertionError("The c5 bit-29 correction violated round one")
    after_a5 = _second_round_prefix(modified, 1)[1]
    after_d5 = _second_round_prefix(modified, 2)[1]
    after_c5 = _second_round_prefix(modified, 3)[1]
    if after_a5 != before_a5 or after_d5 != before_d5:
        raise AssertionError("The c5 bit-29 correction changed a5 or d5")
    if not (after_c5 ^ before_c5) & target or (after_c5 ^ before_d5) & target:
        raise AssertionError("The c5 bit-29 correction missed the target")
    return bytes(
        (word >> (8 * offset)) & 255 for word in modified for offset in range(4)
    )


def correct_c5_bit_with_m8(block: bytes, output_bit: int) -> bytes:
    """Correct c5 bit 29 or 30 through signed m8 and four-word repair.

    The sign flips exactly the matching a3 bit. Recomputing m9..m12 restores
    the rest of round one; a5/d5 stay fixed and c5's requested bit flips.
    """
    if output_bit not in (29, 30):
        raise ValueError("The signed m8 route corrects only c5 bits 29 and 30")
    original = _words(block)
    first = _first_round_outputs(original)
    before_a5, before_d5, before_c5 = first_three_second_round_outputs(block)
    target = 1 << output_bit
    if output_bit == 29 and not (before_c5 ^ before_d5) & target:
        raise ValueError("The c5 bit-29 relation already holds")
    if output_bit == 30 and before_c5 & target:
        raise ValueError("The c5 bit-30 condition already holds")
    delta = 1 << (output_bit - 9)
    changed_m8 = (
        original[8] - delta
        if first[8] & (1 << (output_bit - 6))
        else original[8] + delta
    ) & 0xFFFFFFFF
    corrected = repair_after_word(block, 8, changed_m8)
    after_first = _first_round_outputs(_words(corrected))
    if (
        after_first[:8] != first[:8]
        or after_first[8] ^ first[8] != 1 << (output_bit - 6)
        or after_first[9:] != first[9:]
    ):
        raise AssertionError("The signed m8 repair did not restore round one")
    after_a5, after_d5, after_c5 = first_three_second_round_outputs(corrected)
    if after_a5 != before_a5 or after_d5 != before_d5:
        raise AssertionError("The signed m8 repair changed a5 or d5")
    if not (after_c5 ^ before_c5) & target:
        raise AssertionError("The signed m8 repair did not flip c5")
    if output_bit == 29 and (after_c5 ^ after_d5) & target:
        raise AssertionError("The signed m8 repair missed the c5/d5 relation")
    if output_bit == 30 and not after_c5 & target:
        raise AssertionError("The signed m8 repair did not set c5 bit 30")
    return corrected


def correct_d5_bit18_with_m1(block: bytes) -> bytes:
    """Correct zero-based d5 bit 18 by a signed m1/m4/m5 cancellation."""
    original = _words(block)
    first = _first_round_outputs(original)
    a5, d5, _ = first_three_second_round_outputs(block)
    mask = 1 << 13
    target = 1 << 18
    if (first[0] & mask) != (_INITIAL[1] & mask):
        raise ValueError("The a1/b0 selector guard is absent")
    if first[2] & mask or first[3] & mask:
        raise ValueError("The c1/b1 zero guards are absent")
    if not (d5 ^ a5) & target:
        raise ValueError("The d5 target relation already holds")
    direction = 1 if not first[1] & mask else -1
    modified = original.copy()
    modified[1] = (modified[1] + direction * (1 << 6)) & 0xFFFFFFFF
    modified[4] = (modified[4] - direction * mask) & 0xFFFFFFFF
    modified[5] = (modified[5] - direction * mask) & 0xFFFFFFFF
    corrected = bytes(
        (word >> (8 * offset)) & 255 for word in modified for offset in range(4)
    )
    after_first = _first_round_outputs(modified)
    if (
        after_first[0] != first[0]
        or after_first[1] ^ first[1] != mask
        or after_first[2:] != first[2:]
    ):
        raise AssertionError("The signed d5 correction did not rejoin round one")
    after_a5, after_d5, _ = first_three_second_round_outputs(corrected)
    if after_a5 != a5:
        raise AssertionError("The signed d5 correction changed a5")
    if not (after_d5 ^ d5) & target or (after_d5 ^ after_a5) & target:
        raise AssertionError("The signed d5 correction missed its target")
    return corrected


def correct_c5_bit_with_m5(block: bytes, output_bit: int) -> bytes:
    """Correct c5 bit 25 or 26, repairing c2 through the inverse m6 step."""
    if output_bit not in (25, 26):
        raise ValueError("The m5 route corrects only c5 bits 25 and 26")
    original = _words(block)
    first = _first_round_outputs(original)
    a5, d5, c5 = first_three_second_round_outputs(block)
    bit = 1 << (output_bit - 9)
    target = 1 << output_bit
    if first[5] & bit:
        raise ValueError("The d2 zero guard is absent")
    if first[6] & bit:
        raise ValueError("The c2 zero guard is absent")
    if first[7] & bit:
        raise ValueError("The b2 zero guard is absent")
    if not (c5 ^ d5) & target:
        raise ValueError("The c5 target relation already holds")
    modified = original.copy()
    modified[5] = (modified[5] + (1 << (output_bit - 16))) & 0xFFFFFFFF
    changed_d2 = MD4.round1Operation(
        first[1], first[4], first[3], first[2], modified[5], 7
    )
    modified[6] = MD4.unround1Operation(
        first[2], changed_d2, first[4], first[3], first[6], 11
    )
    modified[8] = (modified[8] - bit) & 0xFFFFFFFF
    modified[9] = (modified[9] - bit) & 0xFFFFFFFF
    corrected = bytes(
        (word >> (8 * offset)) & 255 for word in modified for offset in range(4)
    )
    after_first = _first_round_outputs(modified)
    if (
        after_first[:5] != first[:5]
        or after_first[5] ^ first[5] != bit
        or after_first[6:] != first[6:]
    ):
        raise AssertionError("The m5/m6/m8/m9 correction did not rejoin round one")
    after_a5, after_d5, after_c5 = first_three_second_round_outputs(corrected)
    if after_a5 != a5 or after_d5 != d5:
        raise AssertionError("The m5/m6/m8/m9 correction changed a5 or d5")
    if not (after_c5 ^ c5) & target or (after_c5 ^ after_d5) & target:
        raise AssertionError("The m5/m6/m8/m9 correction missed the c5 target")
    return corrected


def naito_c5_bit32_correction(block: bytes) -> bytes:
    """Apply Table 3's m14 carry correction to c5's high bit.

    The bit-30 carry guard is essential: m14 changes c4 at bit 21, so the
    c5 preimage changes at bit 21. Only a carry reaches c5's high bit.
    Replay checks the unaffected b4, a5, and d5 outputs and the target bit.
    """
    original = _words(block)
    first = _first_round_outputs(original)
    bit = 1 << 21
    high = 1 << 31
    if first[14] & bit:
        raise ValueError("The c4 bit-21 zero guard is absent")
    if (first[13] & bit) != (first[12] & bit):
        raise ValueError("The d4/a4 bit-21 equality guard is absent")
    if (first[15] & bit) != (first[13] & bit):
        raise ValueError("The b4/d4 bit-21 equality guard is absent")
    before_a5 = _second_round_prefix(original, 1)[1]
    before_d5 = _second_round_prefix(original, 2)[1]
    before_c5 = _second_round_prefix(original, 3)[1]
    if (before_a5 & bit) != (first[15] & bit):
        raise ValueError("The a5/b4 bit-21 equality guard is absent")
    if not before_c5 & (1 << 30):
        raise ValueError("The c5 bit-30 carry guard is absent")
    if not (before_c5 ^ before_d5) & high:
        raise ValueError("The c5 bit-32 condition already holds")
    modified = original.copy()
    modified[14] = (modified[14] + (1 << 10)) & 0xFFFFFFFF
    after_first = _first_round_outputs(modified)
    if (
        after_first[:14] != first[:14]
        or after_first[14] ^ first[14] != bit
        or after_first[15] != first[15]
    ):
        raise AssertionError("The c5 correction violated its first-round guards")
    after_a5 = _second_round_prefix(modified, 1)[1]
    after_d5 = _second_round_prefix(modified, 2)[1]
    after_c5 = _second_round_prefix(modified, 3)[1]
    if after_a5 != before_a5 or after_d5 != before_d5:
        raise AssertionError("The c5 correction changed a5 or d5")
    if not (after_c5 ^ before_c5) & high or (after_c5 ^ before_d5) & high:
        raise AssertionError("The c5 correction did not reach the target high bit")
    return bytes(
        (word >> (8 * offset)) & 255 for word in modified for offset in range(4)
    )


def force_second_round_step(block: bytes, step: int, target: int) -> bytes:
    """Target a5, d5 or c5 exactly; rejoin round one and keep prior round-two steps."""
    if not 0 <= step <= 2:
        raise ValueError("Four-word repair supports second-round steps a5, d5, c5")
    if not 0 <= target < 1 << 32:
        raise ValueError("MD4 target must be a 32-bit unsigned integer")
    words = _words(block)
    a, b, c, d = _second_round_prefix(words, step)
    majority = (b & c) | (b & d) | (c & d)
    shift = _SECOND_SHIFTS[step]
    preimage = ((target >> shift) | (target << (32 - shift))) & 0xFFFFFFFF
    new_word = (preimage - a - majority - 0x5A827999) & 0xFFFFFFFF
    return repair_after_word(block, 4 * step, new_word)


def force_a5(block: bytes, target: int) -> bytes:
    return force_second_round_step(block, 0, target)


def force_d5(block: bytes, target: int) -> bytes:
    return force_second_round_step(block, 1, target)


def force_c5(block: bytes, target: int) -> bytes:
    return force_second_round_step(block, 2, target)


def force_first_three(block: bytes, a5: int, d5: int, c5: int) -> bytes:
    """Force all three outputs while preserving the original round-one state."""
    return force_c5(force_d5(force_a5(block, a5), d5), c5)


def naito_masked_b3_candidate(block: bytes, mask: int) -> bytes:
    """Change selected b3 bits by inverting m11, then restore b4 through m15.

    A mask is admissible only when the intervening a4, d4 and c4 outputs
    remain fixed. This is the direct inverse form of Naito's free-bit step.
    """
    if not 0 <= mask < 1 << 32:
        raise ValueError("The b3 mask must be a 32-bit unsigned integer")
    original = _words(block)
    targets = _first_round_outputs(original)
    modified = original.copy()
    modified[11] = MD4.unround1Operation(
        *_first_round(original, 11), targets[11] ^ mask, 19
    )
    changed = _first_round_outputs(modified)[11:15]
    if changed != (targets[11] ^ mask, *targets[12:15]):
        raise ValueError("The mask changes a4, d4 or c4")
    modified[15] = MD4.unround1Operation(*_first_round(modified, 15), targets[15], 19)
    if _first_round(modified, 16) != _first_round(original, 16):
        raise AssertionError("Naito m15 repair did not restore the first-round state")
    output = bytearray(64)
    for index, word in enumerate(modified):
        for offset in range(4):
            output[4 * index + offset] = (word >> (8 * offset)) & 255
    return bytes(output)


def naito_incremental_b3_candidate(block: bytes, mask: int) -> bytes:
    """Use Naito's per-bit m11 additions, then repair m15; check against round one."""
    if not 0 <= mask < 1 << 32:
        raise ValueError("The b3 mask must be a 32-bit unsigned integer")
    original = _words(block)
    targets = _first_round_outputs(original)
    modified = original.copy()
    before = _first_round(original, 11)
    b3 = targets[11]
    for input_bit in range(32):
        output_bit = (19 + input_bit) % 32
        if mask & (1 << output_bit):
            delta = 1 << input_bit
            modified[11] = (
                modified[11] - delta if b3 & (1 << output_bit) else modified[11] + delta
            ) & 0xFFFFFFFF
            b3 = MD4.round1Operation(*before, modified[11], 19)
    if b3 != targets[11] ^ mask:
        raise AssertionError(
            "Incremental m11 changes failed to reach the selected b3 mask"
        )
    if _first_round_outputs(modified)[12:15] != targets[12:15]:
        raise ValueError("The mask changes a4, d4 or c4")
    modified[15] = MD4.unround1Operation(*_first_round(modified, 15), targets[15], 19)
    if _first_round(modified, 16) != _first_round(original, 16):
        raise AssertionError(
            "Incremental m15 repair did not restore the first-round state"
        )
    output = bytearray(64)
    for index, word in enumerate(modified):
        for offset in range(4):
            output[4 * index + offset] = (word >> (8 * offset)) & 255
    return bytes(output)
