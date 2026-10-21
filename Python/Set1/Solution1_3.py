"""Exhaustively search all 256 single-byte XOR keys with an English heuristic."""

from dataclasses import dataclass

from Python.Set1.Solution1_1 import decode_hex, decode_hex_manual

INPUT_HEX = "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"
EXPECTED_KEY = 0x58
EXPECTED_PLAINTEXT = b"Cooking MC's like a pound of bacon"

# Rounded log probabilities, scaled by 100. Integer arithmetic is reproducible
# across Python, C# and Lean. This is a language heuristic, not a correctness oracle.
LETTER_WEIGHTS = (
    -279,
    -449,
    -410,
    -345,
    -235,
    -409,
    -419,
    -309,
    -295,
    -677,
    -464,
    -350,
    -401,
    -298,
    -288,
    -424,
    -725,
    -310,
    -305,
    -266,
    -388,
    -492,
    -395,
    -679,
    -420,
    -746,
)


def byte_score(value: int) -> int:
    if 65 <= value <= 90:
        return LETTER_WEIGHTS[value - 65]
    if 97 <= value <= 122:
        return LETTER_WEIGHTS[value - 97]
    if value == 32:
        return -160
    if value in (9, 10, 13):
        return -500
    if value in (46, 44, 59, 58, 33, 63, 39, 34, 45):
        return -550
    if 48 <= value <= 57:
        return -650
    return -1000 if 32 <= value <= 126 else -2000


def english_score(data: bytes) -> int:
    return sum(map(byte_score, data))


def single_byte_xor(data: bytes, key: int) -> bytes:
    if not 0 <= key <= 255:
        raise ValueError("A single-byte XOR key must be in 0..255")
    return bytes(value ^ key for value in data)


@dataclass(frozen=True)
class SingleByteXorResult:
    key: int
    plaintext: bytes
    score: int


def rank_single_byte_xor(ciphertext: bytes) -> list[SingleByteXorResult]:
    if not ciphertext:
        raise ValueError("Cannot infer a key from an empty ciphertext")
    candidates = (
        SingleByteXorResult(key, plain, english_score(plain))
        for key in range(256)
        for plain in [single_byte_xor(ciphertext, key)]
    )
    return sorted(candidates, key=lambda result: (-result.score, result.key))


def break_single_byte_xor(ciphertext: bytes) -> SingleByteXorResult:
    return rank_single_byte_xor(ciphertext)[0]


def break_single_byte_xor_manual(ciphertext: bytes) -> SingleByteXorResult:
    """Scan every key directly; strict updates retain the lowest-key tie."""
    if not ciphertext:
        raise ValueError("Cannot infer a key from an empty ciphertext")
    initial = single_byte_xor(ciphertext, 0)
    best = SingleByteXorResult(0, initial, english_score(initial))
    for key in range(1, 256):
        plaintext = single_byte_xor(ciphertext, key)
        candidate = SingleByteXorResult(key, plaintext, english_score(plaintext))
        if candidate.score > best.score:
            best = candidate
    return best


def challenge3() -> bool:
    result = break_single_byte_xor(decode_hex(INPUT_HEX))
    manual = break_single_byte_xor_manual(decode_hex_manual(INPUT_HEX))
    return (
        result.key == EXPECTED_KEY
        and result.plaintext == EXPECTED_PLAINTEXT
        and manual == result
    )


def main() -> None:
    result = break_single_byte_xor(decode_hex(INPUT_HEX))
    if not challenge3():
        raise SystemExit("Challenge 3 failed")
    print(f"Key: 0x{result.key:02x}")
    print(result.plaintext.decode("ascii"))


if __name__ == "__main__":
    main()
