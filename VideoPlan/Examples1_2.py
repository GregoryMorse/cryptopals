"""Executable explanations used in the fixed-XOR film, not extra solution APIs."""


# video:rotate:start
def rotate_left(value: int, count: int, width: int = 8) -> int:
    if width <= 0:
        raise ValueError("Width must be positive")
    mask = (1 << width) - 1
    value &= mask
    count %= width
    return ((value << count) | (value >> (width - count))) & mask


# video:rotate:end


def extract_bits(value: int, offset: int, count: int) -> int:
    """Offset is counted from the least significant bit, starting at zero."""
    if value < 0 or offset < 0 or count < 0:
        raise ValueError("Expected nonnegative value, offset and count")
    return (value >> offset) & ((1 << count) - 1)


def add_with_carry(left: int, right: int, width: int = 8) -> tuple[int, bool]:
    if width <= 0 or not 0 <= left < 1 << width or not 0 <= right < 1 << width:
        raise ValueError("Operands must fit the selected unsigned width")
    total = left + right
    return total & ((1 << width) - 1), total >= 1 << width
