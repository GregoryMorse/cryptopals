"""Educational SHA-1/MD4 compression with explicit public-state continuation.

Arithmetic is modulo 2^32. Padding includes the *total* original byte count,
including any unknown secret prefix. No platform hash implementation is used.
"""

from collections.abc import Callable
from dataclasses import dataclass

MASK = 2**32 - 1
LIMIT = 2**61


def rol(word: int, count: int) -> int:
    return ((word << count) | (word >> (32 - count))) & MASK


def glue_padding(length: int, byteorder: str) -> bytes:
    if not 0 <= length < LIMIT or byteorder not in ("big", "little"):
        raise ValueError("Use a byte count below 2^61 and big/little byte order")
    return b"\x80" + bytes((-length - 9) % 64) + (length * 8).to_bytes(8, byteorder)


def sha1_compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    if len(state) != 5 or len(block) != 64:
        raise ValueError("SHA-1 compression needs five words and one 64-byte block")
    words = [int.from_bytes(block[i : i + 4], "big") for i in range(0, 64, 4)]
    for i in range(16, 80):
        words.append(
            rol(words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16], 1)
        )
    a, b, c, d, e = state
    for i, word in enumerate(words):
        if i < 20:
            f, constant = (b & c) | (~b & d), 0x5A827999
        elif i < 40:
            f, constant = b ^ c ^ d, 0x6ED9EBA1
        elif i < 60:
            f, constant = (b & c) | (b & d) | (c & d), 0x8F1BBCDC
        else:
            f, constant = b ^ c ^ d, 0xCA62C1D6
        a, b, c, d, e = (
            (rol(a, 5) + f + e + word + constant) & MASK,
            a,
            rol(b, 30),
            c,
            d,
        )
    return tuple(
        (old + new) & MASK for old, new in zip(state, (a, b, c, d, e), strict=True)
    )


def _read_big_word_manual(data: bytes, offset: int) -> int:
    word = 0
    for index in range(4):
        word = (word << 8) | data[offset + index]
    return word


def _write_big_word_manual(word: int) -> bytes:
    return bytes((word >> (24 - 8 * index)) & 0xFF for index in range(4))


def glue_padding_manual(length: int, byteorder: str) -> bytes:
    if not 0 <= length < LIMIT or byteorder not in ("big", "little"):
        raise ValueError("Use a byte count below 2^61 and big/little byte order")
    bit_length = length * 8
    trailer = bytearray(8)
    for index in range(8):
        position = 7 - index if byteorder == "big" else index
        trailer[position] = (bit_length >> (index * 8)) & 0xFF
    return b"\x80" + bytes((-length - 9) % 64) + bytes(trailer)


def sha1_compress_manual(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    if len(state) != 5 or len(block) != 64:
        raise ValueError("SHA-1 compression needs five words and one 64-byte block")
    words = [_read_big_word_manual(block, offset) for offset in range(0, 64, 4)]
    for index in range(16, 80):
        words.append(
            rol(
                words[index - 3]
                ^ words[index - 8]
                ^ words[index - 14]
                ^ words[index - 16],
                1,
            )
        )
    a, b, c, d, e = state
    for index in range(80):
        if index < 20:
            function, constant = (b & c) | (~b & d), 0x5A827999
        elif index < 40:
            function, constant = b ^ c ^ d, 0x6ED9EBA1
        elif index < 60:
            function, constant = (b & c) | (b & d) | (c & d), 0x8F1BBCDC
        else:
            function, constant = b ^ c ^ d, 0xCA62C1D6
        a, b, c, d, e = (
            (rol(a, 5) + function + e + words[index] + constant) & MASK,
            a,
            rol(b, 30),
            c,
            d,
        )
    final = (a, b, c, d, e)
    return tuple((state[index] + final[index]) & MASK for index in range(5))


def sha1_digest_manual(message: bytes) -> bytes:
    state = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
    padded = message + glue_padding_manual(len(message), "big")
    for offset in range(0, len(padded), 64):
        state = sha1_compress_manual(state, padded[offset : offset + 64])
    return b"".join(_write_big_word_manual(word) for word in state)


def sha1_resume_manual(suffix: bytes, digest: bytes, processed: int) -> bytes:
    if len(digest) != 20 or not 0 <= processed < LIMIT or processed % 64:
        raise ValueError("Use a SHA-1 tag and an aligned processed byte count")
    if processed + len(suffix) >= LIMIT:
        raise ValueError("Hash byte count must stay below 2^61")
    state = tuple(_read_big_word_manual(digest, offset) for offset in range(0, 20, 4))
    padded = suffix + glue_padding_manual(processed + len(suffix), "big")
    for offset in range(0, len(padded), 64):
        state = sha1_compress_manual(state, padded[offset : offset + 64])
    return b"".join(_write_big_word_manual(word) for word in state)


def md4_compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    if len(state) != 4 or len(block) != 64:
        raise ValueError("MD4 compression needs four words and one 64-byte block")
    words = [int.from_bytes(block[i : i + 4], "little") for i in range(0, 64, 4)]
    a, b, c, d = state
    for round_number, shifts, order, constant in (
        (0, (3, 7, 11, 19), range(16), 0),
        (1, (3, 5, 9, 13), (4 * (i % 4) + i // 4 for i in range(16)), 0x5A827999),
        (
            2,
            (3, 9, 11, 15),
            (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15),
            0x6ED9EBA1,
        ),
    ):
        for step, index in enumerate(order):
            if round_number == 0:
                f = (b & c) | (~b & d)
            elif round_number == 1:
                f = (b & c) | (b & d) | (c & d)
            else:
                f = b ^ c ^ d
            a, b, c, d = (
                d,
                rol((a + f + words[index] + constant) & MASK, shifts[step % 4]),
                b,
                c,
            )
    return tuple(
        (old + new) & MASK for old, new in zip(state, (a, b, c, d), strict=True)
    )


def _read_little_word_manual(data: bytes, offset: int) -> int:
    word = 0
    for index in range(4):
        word |= data[offset + index] << (8 * index)
    return word


def _write_little_word_manual(word: int) -> bytes:
    return bytes((word >> (8 * index)) & 0xFF for index in range(4))


def md4_compress_manual(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    if len(state) != 4 or len(block) != 64:
        raise ValueError("MD4 compression needs four words and one 64-byte block")
    words = [_read_little_word_manual(block, offset) for offset in range(0, 64, 4)]
    a, b, c, d = state
    orders = (
        tuple(range(16)),
        tuple(4 * (index % 4) + index // 4 for index in range(16)),
        (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15),
    )
    shifts = ((3, 7, 11, 19), (3, 5, 9, 13), (3, 9, 11, 15))
    constants = (0, 0x5A827999, 0x6ED9EBA1)
    for round_number in range(3):
        for step in range(16):
            if round_number == 0:
                function = (b & c) | (~b & d)
            elif round_number == 1:
                function = (b & c) | (b & d) | (c & d)
            else:
                function = b ^ c ^ d
            a, b, c, d = (
                d,
                rol(
                    (a + function + words[orders[round_number][step]]
                     + constants[round_number]) & MASK,
                    shifts[round_number][step % 4],
                ),
                b,
                c,
            )
    final = (a, b, c, d)
    return tuple((state[index] + final[index]) & MASK for index in range(4))


def md4_digest_manual(message: bytes) -> bytes:
    state = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
    padded = message + glue_padding_manual(len(message), "little")
    for offset in range(0, len(padded), 64):
        state = md4_compress_manual(state, padded[offset : offset + 64])
    return b"".join(_write_little_word_manual(word) for word in state)


def md4_resume_manual(suffix: bytes, digest: bytes, processed: int) -> bytes:
    if len(digest) != 16 or not 0 <= processed < LIMIT or processed % 64:
        raise ValueError("Use an MD4 tag and an aligned processed byte count")
    if processed + len(suffix) >= LIMIT:
        raise ValueError("Hash byte count must stay below 2^61")
    state = tuple(
        _read_little_word_manual(digest, offset) for offset in range(0, 16, 4)
    )
    padded = suffix + glue_padding_manual(processed + len(suffix), "little")
    for offset in range(0, len(padded), 64):
        state = md4_compress_manual(state, padded[offset : offset + 64])
    return b"".join(_write_little_word_manual(word) for word in state)


@dataclass(frozen=True)
class HashSpec:
    name: str
    initial: tuple[int, ...]
    byteorder: str
    compress: Callable[[tuple[int, ...], bytes], tuple[int, ...]]

    @property
    def digest_size(self) -> int:
        return 4 * len(self.initial)

    def new(
        self, *, state: tuple[int, ...] | None = None, processed: int = 0
    ) -> "HashContext":
        return HashContext(self, state=state, processed=processed)

    def digest(self, data: bytes) -> bytes:
        return self.new().update(data).digest()

    def resume(self, suffix: bytes, digest: bytes, processed: int) -> bytes:
        if len(digest) != self.digest_size:
            raise ValueError("Digest has the wrong length")
        state = tuple(
            int.from_bytes(digest[i : i + 4], self.byteorder)
            for i in range(0, len(digest), 4)
        )
        return self.new(state=state, processed=processed).update(suffix).digest()


class HashContext:
    def __init__(
        self,
        spec: HashSpec,
        *,
        state: tuple[int, ...] | None = None,
        processed: int = 0,
    ):
        words = spec.initial if state is None else tuple(state)
        if (
            len(words) != len(spec.initial)
            or any(not 0 <= word <= MASK for word in words)
            or not 0 <= processed < LIMIT
            or processed % 64
        ):
            raise ValueError(
                "Use valid 32-bit state words and a complete-block byte count"
            )
        self._spec, self._state, self._processed = spec, words, processed
        self._buffer = b""

    def copy(self) -> "HashContext":
        result = HashContext(self._spec, state=self._state, processed=self._processed)
        result._buffer = self._buffer
        return result

    def update(self, data: bytes) -> "HashContext":
        if self._processed + len(self._buffer) + len(data) >= LIMIT:
            raise ValueError("Hash byte count must stay below 2^61")
        combined = self._buffer + data
        count = len(combined) // 64 * 64
        for index in range(0, count, 64):
            self._state = self._spec.compress(self._state, combined[index : index + 64])
        self._processed += count
        self._buffer = combined[count:]
        return self

    def digest(self) -> bytes:
        total = self._processed + len(self._buffer)
        final = self._buffer + glue_padding(total, self._spec.byteorder)
        state = self._state
        for index in range(0, len(final), 64):
            state = self._spec.compress(state, final[index : index + 64])
        return b"".join(word.to_bytes(4, self._spec.byteorder) for word in state)


SHA1 = HashSpec(
    "SHA-1",
    (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0),
    "big",
    sha1_compress,
)
MD4 = HashSpec(
    "MD4",
    (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476),
    "little",
    md4_compress,
)
