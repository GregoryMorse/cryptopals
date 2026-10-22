"""Explicit integer encodings and elementary public-key arithmetic."""

from math import gcd

from Python.entropy import Entropy, SecureEntropy
from Python.reliability import (
    PRIMALITY_ROUNDS,
    PRIME_CANDIDATE_LIMIT,
    UNIFORM_REJECTION_ATTEMPTS,
)


def encode_integer(value: int) -> bytes:
    """Unsigned minimal big endian; zero has the single-byte encoding 00."""
    if value < 0:
        raise ValueError("Integer must be nonnegative")
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def encode_integer_manual(value: int) -> bytes:
    if value < 0:
        raise ValueError("Integer must be nonnegative")
    if value == 0:
        return b"\0"
    digits = bytearray()
    while value:
        digits.append(value & 0xFF)
        value >>= 8
    digits.reverse()
    return bytes(digits)


def decode_integer_manual(data: bytes) -> int:
    value = 0
    for digit in data:
        value = 256 * value + digit
    return value


def encode_fields(*values: int) -> bytes:
    """Length-prefixed integer fields avoid ambiguous concatenations."""
    fields = [encode_integer(value) for value in values]
    return b"".join(len(field).to_bytes(4, "big") + field for field in fields)


def encode_utf8_manual(text: str) -> bytes:
    result = bytearray()
    for char in text:
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("UTF-8 cannot encode an isolated surrogate")
        if code < 0x80:
            result.append(code)
        elif code < 0x800:
            result.extend((0xC0 | (code >> 6), 0x80 | (code & 0x3F)))
        elif code < 0x10000:
            result.extend(
                (0xE0 | (code >> 12), 0x80 | ((code >> 6) & 0x3F),
                 0x80 | (code & 0x3F))
            )
        else:
            result.extend(
                (0xF0 | (code >> 18), 0x80 | ((code >> 12) & 0x3F),
                 0x80 | ((code >> 6) & 0x3F), 0x80 | (code & 0x3F))
            )
    return bytes(result)


def encode_fields_manual(*values: int) -> bytes:
    result = bytearray()
    for value in values:
        field = encode_integer_manual(value)
        if len(field) > 0xFFFFFFFF:
            raise ValueError("An integer field exceeds the four-byte length limit")
        for shift in (24, 16, 8, 0):
            result.append((len(field) >> shift) & 0xFF)
        result.extend(field)
    return bytes(result)


def random_below(bound: int, entropy: Entropy) -> int:
    if bound <= 0:
        raise ValueError("Bound must be positive")
    width = (bound.bit_length() + 7) // 8
    mask = (1 << bound.bit_length()) - 1
    for _ in range(UNIFORM_REJECTION_ATTEMPTS):
        value = int.from_bytes(entropy.bytes(width), "big") & mask
        if value < bound:
            return value
    raise RuntimeError("Uniform rejection sampling exceeded its reliability budget")


def random_below_manual(bound: int, entropy: Entropy) -> int:
    if bound <= 0:
        raise ValueError("Bound must be positive")
    width = (bound.bit_length() + 7) // 8
    range_size = 1 << bound.bit_length()
    for _ in range(UNIFORM_REJECTION_ATTEMPTS):
        value = decode_integer_manual(entropy.bytes(width)) % range_size
        if value < bound:
            return value
    raise RuntimeError("Uniform rejection sampling exceeded its reliability budget")


def modexp(base: int, exponent: int, modulus: int) -> int:
    """Square-and-multiply, reducing after every multiplication."""
    if exponent < 0 or modulus <= 0:
        raise ValueError("Use a nonnegative exponent and positive modulus")
    result, base = 1 % modulus, base % modulus
    while exponent:
        if exponent & 1:
            result = result * base % modulus
        base = base * base % modulus
        exponent >>= 1
    return result


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Return nonnegative gcd and Bézout coefficients, including signed inputs."""
    old_r, r, old_s, s, old_t, t = abs(a), abs(b), 1, 0, 0, 1
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    return old_r, old_s if a >= 0 else -old_s, old_t if b >= 0 else -old_t


def invmod(value: int, modulus: int) -> int:
    if modulus <= 1:
        raise ValueError("Inverse modulus must exceed one")
    divisor, coefficient, _ = extended_gcd(value, modulus)
    if divisor != 1:
        raise ValueError("Value has no multiplicative inverse")
    return coefficient % modulus


def integer_root(value: int, degree: int = 3) -> int:
    """Floor root using integer Newton iteration; no floating-point rounding."""
    if value < 0 or degree < 1:
        raise ValueError("Use a nonnegative value and positive degree")
    if value < 2 or degree == 1:
        return value
    if degree >= value.bit_length():
        return 1
    estimate = 1 << ((value.bit_length() + degree - 1) // degree)
    while True:
        updated = (
            (degree - 1) * estimate + value // estimate ** (degree - 1)
        ) // degree
        if updated >= estimate:
            return estimate
        estimate = updated


def is_probable_prime(
    value: int, *, rounds: int = PRIMALITY_ROUNDS, entropy: Entropy | None = None,
    manual: bool = False,
) -> bool:
    """Deterministic below 2^64; randomized Miller–Rabin for larger integers."""
    if rounds < 1:
        raise ValueError("Use at least one Miller–Rabin round")
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if value in small:
        return True
    if value < 2 or any(value % prime == 0 for prime in small):
        return False
    odd, shifts = value - 1, 0
    while odd % 2 == 0:
        odd //= 2
        shifts += 1
    if value < 2**64:
        bases = (2, 325, 9375, 28178, 450775, 9780504, 1795265022)
    else:
        source = entropy or SecureEntropy()
        sample = random_below_manual if manual else random_below
        bases = (2 + sample(value - 3, source) for _ in range(rounds))
    for base in bases:
        base %= value
        if base == 0:
            continue
        witness = modexp(base, odd, value)
        if witness in (1, value - 1):
            continue
        for _ in range(shifts - 1):
            witness = witness * witness % value
            if witness == value - 1:
                break
        else:
            return False
    return True


def generate_prime(
    bits: int,
    *,
    exponent: int = 3,
    entropy: Entropy | None = None,
    candidate_limit: int = PRIME_CANDIDATE_LIMIT,
    manual: bool = False,
) -> int:
    if bits < 16 or exponent < 3 or exponent % 2 == 0 or candidate_limit < 1:
        raise ValueError("Use at least 16 bits and an odd exponent of at least three")
    source = entropy or SecureEntropy()
    for _ in range(candidate_limit):
        sample = random_below_manual if manual else random_below
        word = sample(1 << bits, source)
        candidate = (
            (1 << (bits - 1)) + 2 * ((word // 2) % (1 << (bits - 2))) + 1
            if manual else word | (1 << (bits - 1)) | 1
        )
        divisor = (extended_gcd(candidate - 1, exponent)[0] if manual
                   else gcd(candidate - 1, exponent))
        if divisor == 1 and is_probable_prime(
            candidate, entropy=source, manual=manual
        ):
            return candidate
    raise RuntimeError("Prime generation exceeded its candidate budget")
