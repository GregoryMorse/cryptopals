"""Convert compact hexadecimal to RFC 4648 Base64 via raw bytes.

Both cases are accepted. Reject whitespace, prefixes and malformed pairs, as C#
does. The payload can contain any byte; it is never decoded as text.
"""

# video:program-input:start
from base64 import b64encode
from string import hexdigits

INPUT_HEX = (
    "49276d206b696c6c696e6720796f757220627261696e206c696b65"
    "206120706f69736f6e6f7573206d757368726f6f6d"
)
EXPECTED_BASE64 = "SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t"
# video:program-input:end
BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


# video:program-conversion:start
def decode_hex(hex_text: str) -> bytes:
    """Decode compact hex; reject malformed pairs."""
    if len(hex_text) % 2 or any(char not in hexdigits for char in hex_text):
        raise ValueError("Expected an even number of hexadecimal digits")
    return bytes.fromhex(hex_text)


# video:library:start
def hex_to_base64(hex_text: str) -> str:
    data = decode_hex(hex_text)
    return b64encode(data).decode("ascii")


# video:library:end
# video:program-conversion:end


# video:manual:start
def encode_base64(data: bytes) -> str:
    """Educational encoder; prefer the library in application code."""
    result = []
    for offset in range(0, len(data), 3):
        chunk = data[offset : offset + 3]
        word = chunk[0] << 16
        if len(chunk) > 1:
            word |= chunk[1] << 8
        if len(chunk) > 2:
            word |= chunk[2]
        quartet = "".join(
            BASE64_ALPHABET[(word >> shift) & 63] for shift in (18, 12, 6, 0)
        )
        result.append(quartet[: len(chunk) + 1] + "=" * (3 - len(chunk)))
    return "".join(result)


# video:manual:end


def _hex_nibble(char: str) -> int:
    code = ord(char)
    if 48 <= code <= 57:
        return code - 48
    if 97 <= code <= 102:
        return code - 97 + 10
    if 65 <= code <= 70:
        return code - 65 + 10
    raise ValueError("Expected a hexadecimal digit")


def decode_hex_manual(hex_text: str) -> bytes:
    """Decode compact ASCII hex without the standard-library converter."""
    if len(hex_text) % 2:
        raise ValueError("Expected an even number of hexadecimal digits")
    result = bytearray(len(hex_text) // 2)
    for index in range(len(result)):
        result[index] = (_hex_nibble(hex_text[2 * index]) << 4) | _hex_nibble(
            hex_text[2 * index + 1]
        )
    return bytes(result)


def hex_to_base64_manual(hex_text: str) -> str:
    """The complete manual route corresponding to the Lean model."""
    return encode_base64(decode_hex_manual(hex_text))


def _base64_digit(char: str) -> int:
    code = ord(char)
    if 65 <= code <= 90:
        return code - 65
    if 97 <= code <= 122:
        return code - 97 + 26
    if 48 <= code <= 57:
        return code - 48 + 52
    if char == "+":
        return 62
    if char == "/":
        return 63
    raise ValueError("Expected a Base64 alphabet character")


def decode_base64_manual(text: str) -> bytes:
    """Decode canonical padded RFC 4648 Base64 without library conversion."""
    if len(text) % 4:
        raise ValueError("Base64 requires complete four-character groups")
    result = bytearray()
    for offset in range(0, len(text), 4):
        quartet = text[offset : offset + 4]
        first = _base64_digit(quartet[0])
        second = _base64_digit(quartet[1])
        if quartet[2] == "=":
            if quartet[3] != "=" or offset + 4 != len(text) or second & 15:
                raise ValueError("Invalid Base64 padding or unused bits")
            result.append((first << 2) | (second >> 4))
        elif quartet[3] == "=":
            third = _base64_digit(quartet[2])
            if offset + 4 != len(text) or third & 3:
                raise ValueError("Invalid Base64 padding or unused bits")
            result.extend(
                ((first << 2) | (second >> 4), (second << 4 | third >> 2) & 255)
            )
        else:
            third = _base64_digit(quartet[2])
            fourth = _base64_digit(quartet[3])
            result.extend(
                (
                    (first << 2) | (second >> 4),
                    (second << 4 | third >> 2) & 255,
                    (third << 6 | fourth) & 255,
                )
            )
    return bytes(result)


# video:program-entry:start
def challenge1() -> bool:
    return (
        hex_to_base64(INPUT_HEX) == EXPECTED_BASE64
        and hex_to_base64_manual(INPUT_HEX) == EXPECTED_BASE64
    )


def main() -> None:
    if not challenge1():
        raise SystemExit("Challenge 1 failed")
    print(hex_to_base64(INPUT_HEX))


if __name__ == "__main__":
    main()
# video:program-entry:end
