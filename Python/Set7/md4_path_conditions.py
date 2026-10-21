"""Independent Python replay of the 126 implemented Wang/Naito path bits.

Step numbering and conditions mirror the Lean MD4Path55 certificate.
The collision modifier itself remains separately implemented.
"""

# lhs step, lhs bit, equality, rhs step, rhs bit; step 48 is initial b0,
# step 49 is constant zero. Bit numbers are zero-based.
CONDITIONS = (
    (0, 6, True, 48, 6),  # a1[6] = b0[6]
    (1, 6, True, 49, 0),  # d1[6] = 0
    (1, 7, True, 0, 7),  # d1[7] = a1[7]
    (1, 10, True, 0, 10),  # d1[10] = a1[10]
    (2, 6, False, 49, 0),  # c1[6] ≠ 0
    (2, 7, False, 49, 0),  # c1[7] ≠ 0
    (2, 10, True, 49, 0),  # c1[10] = 0
    (2, 25, True, 1, 25),  # c1[25] = d1[25]
    (3, 6, False, 49, 0),  # b1[6] ≠ 0
    (3, 7, True, 49, 0),  # b1[7] = 0
    (3, 10, True, 49, 0),  # b1[10] = 0
    (3, 25, True, 49, 0),  # b1[25] = 0
    (4, 7, False, 49, 0),  # a2[7] ≠ 0
    (4, 10, False, 49, 0),  # a2[10] ≠ 0
    (4, 25, True, 49, 0),  # a2[25] = 0
    (4, 13, True, 3, 13),  # a2[13] = b1[13]
    (5, 13, True, 49, 0),  # d2[13] = 0
    (5, 25, False, 49, 0),  # d2[25] ≠ 0
    (5, 18, True, 4, 18),  # d2[18] = a2[18]
    (5, 19, True, 4, 19),  # d2[19] = a2[19]
    (5, 20, True, 4, 20),  # d2[20] = a2[20]
    (5, 21, True, 4, 21),  # d2[21] = a2[21]
    (6, 13, True, 49, 0),  # c2[13] = 0
    (6, 18, True, 49, 0),  # c2[18] = 0
    (6, 19, True, 49, 0),  # c2[19] = 0
    (6, 21, True, 49, 0),  # c2[21] = 0
    (6, 20, False, 49, 0),  # c2[20] ≠ 0
    (6, 12, True, 5, 12),  # c2[12] = d2[12]
    (6, 14, True, 5, 14),  # c2[14] = d2[14]
    (7, 12, False, 49, 0),  # b2[12] ≠ 0
    (7, 13, False, 49, 0),  # b2[13] ≠ 0
    (7, 14, True, 49, 0),  # b2[14] = 0
    (7, 18, True, 49, 0),  # b2[18] = 0
    (7, 19, True, 49, 0),  # b2[19] = 0
    (7, 20, True, 49, 0),  # b2[20] = 0
    (7, 21, True, 49, 0),  # b2[21] = 0
    (7, 16, True, 6, 16),  # b2[16] = c2[16]
    (8, 12, False, 49, 0),  # a3[12] ≠ 0
    (8, 13, False, 49, 0),  # a3[13] ≠ 0
    (8, 14, False, 49, 0),  # a3[14] ≠ 0
    (8, 21, False, 49, 0),  # a3[21] ≠ 0
    (8, 16, True, 49, 0),  # a3[16] = 0
    (8, 18, True, 49, 0),  # a3[18] = 0
    (8, 19, True, 49, 0),  # a3[19] = 0
    (8, 20, True, 49, 0),  # a3[20] = 0
    (8, 22, True, 7, 22),  # a3[22] = b2[22]
    (8, 25, True, 7, 25),  # a3[25] = b2[25]
    (9, 16, True, 49, 0),  # d3[16] = 0
    (9, 19, True, 49, 0),  # d3[19] = 0
    (9, 22, True, 49, 0),  # d3[22] = 0
    (9, 12, False, 49, 0),  # d3[12] ≠ 0
    (9, 13, False, 49, 0),  # d3[13] ≠ 0
    (9, 14, False, 49, 0),  # d3[14] ≠ 0
    (9, 20, False, 49, 0),  # d3[20] ≠ 0
    (9, 21, False, 49, 0),  # d3[21] ≠ 0
    (9, 25, False, 49, 0),  # d3[25] ≠ 0
    (9, 29, True, 8, 29),  # d3[29] = a3[29]
    (10, 19, True, 49, 0),  # c3[19] = 0
    (10, 20, True, 49, 0),  # c3[20] = 0
    (10, 21, True, 49, 0),  # c3[21] = 0
    (10, 22, True, 49, 0),  # c3[22] = 0
    (10, 25, True, 49, 0),  # c3[25] = 0
    (10, 16, False, 49, 0),  # c3[16] ≠ 0
    (10, 29, False, 49, 0),  # c3[29] ≠ 0
    (10, 31, True, 9, 31),  # c3[31] = d3[31]
    (11, 20, False, 49, 0),  # b3[20] ≠ 0
    (11, 21, False, 49, 0),  # b3[21] ≠ 0
    (11, 25, False, 49, 0),  # b3[25] ≠ 0
    (11, 19, True, 49, 0),  # b3[19] = 0
    (11, 29, True, 49, 0),  # b3[29] = 0
    (11, 31, True, 49, 0),  # b3[31] = 0
    (11, 22, True, 10, 22),  # b3[22] = c3[22]
    (12, 29, False, 49, 0),  # a4[29] ≠ 0
    (12, 22, True, 49, 0),  # a4[22] = 0
    (12, 25, True, 49, 0),  # a4[25] = 0
    (12, 31, True, 49, 0),  # a4[31] = 0
    (12, 26, True, 11, 26),  # a4[26] = b3[26]
    (12, 28, True, 11, 28),  # a4[28] = b3[28]
    (13, 22, True, 49, 0),  # d4[22] = 0
    (13, 25, True, 49, 0),  # d4[25] = 0
    (13, 29, True, 49, 0),  # d4[29] = 0
    (13, 26, False, 49, 0),  # d4[26] ≠ 0
    (13, 28, False, 49, 0),  # d4[28] ≠ 0
    (13, 31, False, 49, 0),  # d4[31] ≠ 0
    (14, 26, True, 49, 0),  # c4[26] = 0
    (14, 28, True, 49, 0),  # c4[28] = 0
    (14, 29, True, 49, 0),  # c4[29] = 0
    (14, 22, False, 49, 0),  # c4[22] ≠ 0
    (14, 25, False, 49, 0),  # c4[25] ≠ 0
    (14, 18, True, 13, 18),  # c4[18] = d4[18]
    (15, 25, False, 49, 0),  # b4[25] ≠ 0
    (15, 26, False, 49, 0),  # b4[26] ≠ 0
    (15, 28, False, 49, 0),  # b4[28] ≠ 0
    (15, 18, True, 49, 0),  # b4[18] = 0
    (15, 29, True, 49, 0),  # b4[29] = 0
    (15, 25, True, 14, 25),  # b4[25] = c4[25]
    (15, 31, True, 14, 31),  # b4[31] = c4[31]
    (16, 18, True, 14, 18),  # a5[18] = c4[18]
    (16, 25, False, 49, 0),  # a5[25] ≠ 0
    (16, 28, False, 49, 0),  # a5[28] ≠ 0
    (16, 31, False, 49, 0),  # a5[31] ≠ 0
    (16, 26, True, 49, 0),  # a5[26] = 0
    (16, 19, True, 15, 19),  # a5[19] = b4[19]
    (16, 21, True, 15, 21),  # a5[21] = b4[21]
    (17, 18, True, 16, 18),  # d5[18] = a5[18]
    (17, 25, True, 15, 25),  # d5[25] = b4[25]
    (17, 26, True, 15, 26),  # d5[26] = b4[26]
    (17, 28, True, 15, 28),  # d5[28] = b4[28]
    (17, 31, True, 15, 31),  # d5[31] = b4[31]
    (18, 25, True, 17, 25),  # c5[25] = d5[25]
    (18, 26, True, 17, 26),  # c5[26] = d5[26]
    (18, 28, True, 17, 28),  # c5[28] = d5[28]
    (18, 29, True, 17, 29),  # c5[29] = d5[29]
    (18, 31, True, 17, 31),  # c5[31] = d5[31]
    (19, 28, True, 18, 28),  # b5[28] = c5[28]
    (19, 29, False, 49, 0),  # b5[29] ≠ 0
    (19, 31, True, 49, 0),  # b5[31] = 0
    (20, 28, False, 49, 0),  # a6[28] ≠ 0
    (20, 29, True, 49, 0),  # a6[29] = 0
    (20, 31, False, 49, 0),  # a6[31] ≠ 0
    (21, 28, True, 19, 28),  # d6[28] = b5[28]
    (22, 28, True, 21, 28),  # c6[28] = d6[28]
    (22, 29, False, 21, 29),  # c6[29] ≠ d6[29]
    (22, 31, False, 21, 31),  # c6[31] ≠ d6[31]
    (35, 31, False, 49, 0),  # b9[31] ≠ 0
    (36, 31, False, 49, 0),  # a10[31] ≠ 0
)


def path_steps(block: bytes) -> tuple[int, ...]:
    """Replay all 48 MD4 operations with explicit 32-bit arithmetic."""
    if len(block) != 64:
        raise ValueError("Path replay needs exactly one MD4 block")
    words = [sum(block[4 * i + j] << (8 * j) for j in range(4)) for i in range(16)]
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    outputs = []
    third = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
    shifts = ((3, 7, 11, 19), (3, 5, 9, 13), (3, 9, 11, 15))
    for round_number in range(3):
        for step in range(16):
            word_index = (
                step
                if round_number == 0
                else 4 * (step % 4) + step // 4
                if round_number == 1
                else third[step]
            )
            shift = shifts[round_number][step % 4]
            if round_number == 0:
                nonlinear = (b & c) | (~b & d)
                constant = 0
            elif round_number == 1:
                nonlinear = (b & c) | (b & d) | (c & d)
                constant = 0x5A827999
            else:
                nonlinear = b ^ c ^ d
                constant = 0x6ED9EBA1
            value = (a + nonlinear + words[word_index] + constant) & 0xFFFFFFFF
            result = ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF
            a, b, c, d = d, result, b, c
            outputs.append(result)
    return tuple(outputs)


def has_implemented_path(block: bytes, *, first_round_only: bool = False) -> bool:
    """Check the exact 126 conditions used by the C# verifier."""
    outputs = path_steps(block)
    initial_b = 0xEFCDAB89
    for index, (left_step, left_bit, equal, right_step, right_bit) in enumerate(
        CONDITIONS
    ):
        if first_round_only and index >= 97:
            break
        left = (outputs[left_step] >> left_bit) & 1
        right_word = (
            0
            if right_step == 49
            else initial_b
            if right_step == 48
            else outputs[right_step]
        )
        right = (right_word >> right_bit) & 1
        if (left == right) != equal:
            return False
    return True
