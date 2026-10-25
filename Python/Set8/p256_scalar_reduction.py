"""Manual scalar normalization, separately proved from the raw point caller."""

from . import p256_window_table as points


def reduce_bytes(data: bytes, order: int, *, manual: bool = True) -> int:
    """Read big-endian bytes modulo a positive, at-most-256-bit order.

    The manual route retains a remainder below the order at each bit;
    shifting once therefore needs at most one subtraction. The reference
    route preserves the efficient integer decoder and remainder operation.
    """
    if not isinstance(data, bytes):
        raise TypeError("the scalar must be bytes")
    if not 0 < order <= points.MODULUS:
        raise ValueError("the order must be positive and at most 2**256")
    if not manual:
        scalar = int.from_bytes(data, "big")
        return scalar if scalar < order else scalar % order
    remainder = 0
    for byte in data:
        for position in range(7, -1, -1):
            remainder = 2 * remainder + ((byte >> position) & 1)
            if remainder >= order:
                remainder -= order
    return remainder
