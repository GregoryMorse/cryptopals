"""FIPS 180-4 SHA-256 and RFC 2104 HMAC with explicit byte operations.

No hashlib, hmac, native endian conversion, or bit-rotation helper enters this route.
"""

from Python.Set5.arithmetic import decode_integer_manual

MASK = 0xFFFFFFFF
INITIAL = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
ROUND_CONSTANTS = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,)


def rotate_right(word: int, count: int) -> int:
    return ((word >> count) | (word << (32 - count))) & MASK


def word_bytes(word: int) -> bytes:
    return bytes((word >> (24 - 8 * index)) & 0xFF for index in range(4))


def padding(length: int) -> bytes:
    if not 0 <= length < 2**61:
        raise ValueError("SHA-256 input must have fewer than 2^61 bytes")
    bits = 8 * length
    trailer = bytes((bits >> (56 - 8 * index)) & 0xFF for index in range(8))
    return b"\x80" + bytes((-length - 9) % 64) + trailer


def compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    if len(state) != 8 or len(block) != 64:
        raise ValueError("SHA-256 compression needs eight words and one 64-byte block")
    words = [
        decode_integer_manual(block[offset : offset + 4])
        for offset in range(0, 64, 4)
    ]
    for index in range(16, 64):
        older = words[index - 15]
        recent = words[index - 2]
        small0 = rotate_right(older, 7) ^ rotate_right(older, 18) ^ (older >> 3)
        small1 = rotate_right(recent, 17) ^ rotate_right(recent, 19) ^ (recent >> 10)
        words.append((words[index - 16] + small0 + words[index - 7] + small1) & MASK)
    a, b, c, d, e, f, g, h = state
    for index in range(64):
        large1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25)
        choose = (e & f) ^ ((~e) & g)
        first = (h + large1 + choose + ROUND_CONSTANTS[index] + words[index]) & MASK
        large0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22)
        majority = (a & b) ^ (a & c) ^ (b & c)
        second = (large0 + majority) & MASK
        a, b, c, d, e, f, g, h = (
            (first + second) & MASK, a, b, c, (d + first) & MASK, e, f, g
        )
    final = (a, b, c, d, e, f, g, h)
    return tuple((state[index] + final[index]) & MASK for index in range(8))


def digest(message: bytes) -> bytes:
    state = INITIAL
    padded = message + padding(len(message))
    for offset in range(0, len(padded), 64):
        state = compress(state, padded[offset : offset + 64])
    return b"".join(word_bytes(word) for word in state)


def hmac_digest(key: bytes, message: bytes) -> bytes:
    normalized = digest(key) if len(key) > 64 else key
    block = bytearray(64)
    for index in range(len(normalized)):
        block[index] = normalized[index]
    inner = bytearray(64)
    outer = bytearray(64)
    for index in range(64):
        inner[index] = block[index] ^ 0x36
        outer[index] = block[index] ^ 0x5C
    return digest(bytes(outer) + digest(bytes(inner) + message))
