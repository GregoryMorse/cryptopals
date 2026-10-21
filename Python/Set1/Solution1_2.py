"""Fixed XOR: pair equal-length raw byte buffers, then format as compact hex."""

# video:program-input:start
from Python.Set1.Solution1_1 import decode_hex, decode_hex_manual

LEFT_HEX = "1c0111001f010100061a024b53535009181c"
RIGHT_HEX = "686974207468652062756c6c277320657965"
EXPECTED_HEX = "746865206b696420646f6e277420706c6179"
HEX_ALPHABET = "0123456789abcdef"
# video:program-input:end


# video:primitive:start
def fixed_xor(left: bytes, right: bytes) -> bytes:
    """XOR equal-length buffers into fresh bytes."""
    pairs = zip(left, right, strict=True)
    return bytes(a ^ b for a, b in pairs)


# video:primitive:end


# video:conversion:start
def xor_hex(left_hex: str, right_hex: str) -> str:
    left = decode_hex(left_hex)
    right = decode_hex(right_hex)
    return fixed_xor(left, right).hex()


# video:conversion:end


def encode_hex_manual(data: bytes) -> str:
    """Render bytes as compact lowercase ASCII hex without bytes.hex."""
    return "".join(
        HEX_ALPHABET[value >> 4] + HEX_ALPHABET[value & 15] for value in data
    )


def xor_hex_manual(left_hex: str, right_hex: str) -> str:
    """The Lean-modeled route: manual decode, byte XOR, manual encoding."""
    left = decode_hex_manual(left_hex)
    right = decode_hex_manual(right_hex)
    return encode_hex_manual(fixed_xor(left, right))


# video:program-entry:start
def challenge2() -> bool:
    return (
        xor_hex(LEFT_HEX, RIGHT_HEX) == EXPECTED_HEX
        and xor_hex_manual(LEFT_HEX, RIGHT_HEX) == EXPECTED_HEX
    )


def main() -> None:
    if not challenge2():
        raise SystemExit("Challenge 2 failed")
    print(xor_hex(LEFT_HEX, RIGHT_HEX))


if __name__ == "__main__":
    main()
# video:program-entry:end
