"""Five-bit signed-window recoding used by historical P-256 scalar multiplication.

The recoding is purely arithmetic. It does not model the PARIS256 point formulas
or claim that a fault in any particular window is observable.
"""

from Python.Set8.elliptic_curve import Point, WeierstrassCurve

P256_PRIME = (1 << 256) - (1 << 224) + (1 << 192) + (1 << 96) - 1
P256_ORDER = int(
    "115792089210356248762697446949407573529996955224135760342422259061068512044369"
)
P256_CURVE = WeierstrassCurve(
    P256_PRIME,
    -3,
    int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16),
)
P256_GENERATOR: Point = (
    int("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16),
    int("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16),
)

WINDOW_BITS = 5
WINDOW_MASK = (1 << (WINDOW_BITS + 1)) - 1
SCALAR_BITS = 256


def signed_window(window: int) -> int:
    """Decode a six-bit overlapping window to a digit in [-16, 16]."""
    if not 0 <= window <= WINDOW_MASK:
        raise ValueError("window must contain six bits")
    if window < 32:
        return (window + 1) // 2
    return -((64 - window) // 2)


def signed_window_source(window: int) -> int:
    """Independent transcription of Go's unsigned `boothW5` arithmetic."""
    if not 0 <= window <= WINDOW_MASK:
        raise ValueError("window must contain six bits")
    mask = (1 << 64) - 1
    sign_mask = ~((window >> 5) - 1) & mask
    magnitude = 63 - window
    magnitude = (magnitude & sign_mask) | (window & (~sign_mask & mask))
    magnitude = (magnitude >> 1) + (magnitude & 1)
    return -magnitude if sign_mask & 1 else magnitude


def signed_windows(scalar: int, bits: int = SCALAR_BITS) -> tuple[int, ...]:
    """Return low-to-high signed digits, including the possible top carry."""
    if bits <= 0 or not 0 <= scalar < 1 << bits:
        raise ValueError("scalar must fit the positive bit width")
    shifted = scalar << 1
    return tuple(
        signed_window((shifted >> (WINDOW_BITS * index)) & WINDOW_MASK)
        for index in range(bits // WINDOW_BITS + 1)
    )


def go181_windows(scalar: int) -> tuple[int, ...]:
    """Go 1.8.1 amd64 `p256ScalarMult` window extraction, high to low."""
    if not 0 <= scalar < 1 << SCALAR_BITS:
        raise ValueError("scalar must fit 256 bits")
    words = tuple((scalar >> (64 * index)) & ((1 << 64) - 1) for index in range(4))
    index = 254
    digits = [signed_window(words[index // 64] >> (index % 64) & WINDOW_MASK)]
    while index > 4:
        index -= WINDOW_BITS
        offset = index % 64
        window = words[index // 64] >> offset
        if index < 192:
            window += words[index // 64 + 1] << (64 - offset)
        digits.append(signed_window(window & WINDOW_MASK))
    digits.append(signed_window((words[0] << 1) & WINDOW_MASK))
    return tuple(digits)


def reconstruct(digits: tuple[int, ...]) -> int:
    """Evaluate the signed radix-32 expansion."""
    if any(not -16 <= digit <= 16 for digit in digits):
        raise ValueError("Booth digits must lie in [-16, 16]")
    return sum(digit << (WINDOW_BITS * index) for index, digit in enumerate(digits))


def multiply_signed(point: Point, scalar: int) -> Point:
    """Reference P-256 five-bit schedule using manual affine group operations.

    This is deliberately variable-time and does not emulate vulnerable Go
    projective formulas; it establishes the no-fault group-level schedule.
    """
    if point is None or not P256_CURVE.contains(point):
        raise ValueError("point must be a finite P-256 point")
    digits = go181_windows(scalar)
    multiples: list[Point] = [None]
    for _ in range(16):
        multiples.append(P256_CURVE.add(multiples[-1], point, validate=False))
    result: Point = None
    for digit in digits:
        for _ in range(WINDOW_BITS):
            result = P256_CURVE.add(result, result, validate=False)
        if digit:
            term = multiples[abs(digit)]
            if digit < 0:
                term = P256_CURVE.negate(term)
            result = P256_CURVE.add(result, term, validate=False)
    return result
