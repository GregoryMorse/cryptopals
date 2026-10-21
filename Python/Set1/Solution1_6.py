"""Rank normalized bit distances, transpose columns, then recover repeating XOR."""

from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
from itertools import combinations
from pathlib import Path

from Python.data import DATA, read_base64
from Python.Set1.Solution1_1 import decode_base64_manual
from Python.Set1.Solution1_3 import (
    break_single_byte_xor,
    break_single_byte_xor_manual,
    english_score,
)
from Python.Set1.Solution1_5 import repeating_key_xor

EXPECTED_KEY = b"Terminator X: Bring the noise"
EXPECTED_PLAINTEXT_SHA256 = (
    "24df84533fc2778495577c844bcf3fe1d4d17c68d8c5cbc5a308286db58c69b6"
)


def hamming_distance(left: bytes, right: bytes) -> int:
    return sum((a ^ b).bit_count() for a, b in zip(left, right, strict=True))


def hamming_distance_manual(left: bytes, right: bytes) -> int:
    if len(left) != len(right):
        raise ValueError("Hamming distance requires equal byte lengths")
    distance = 0
    for index in range(len(left)):
        difference = left[index] ^ right[index]
        for _ in range(8):
            distance += difference & 1
            difference >>= 1
    return distance


def normalized_distance(
    data: bytes, key_size: int, *, sample_blocks: int = 8
) -> Fraction:
    if key_size <= 0 or not 2 <= sample_blocks <= 256:
        raise ValueError("Use a positive key size and at least two sample blocks")
    count = min(len(data) // key_size, sample_blocks)
    if count < 2:
        raise ValueError("Need at least two complete blocks for this key size")
    blocks = [data[index * key_size : (index + 1) * key_size] for index in range(count)]
    distances = [hamming_distance(a, b) for a, b in combinations(blocks, 2)]
    return Fraction(sum(distances), len(distances) * key_size)


def normalized_distance_manual(
    data: bytes, key_size: int, *, sample_blocks: int = 8
) -> tuple[int, int]:
    if key_size <= 0 or not 2 <= sample_blocks <= 256:
        raise ValueError("Use a positive key size and at least two sample blocks")
    count = min(len(data) // key_size, sample_blocks)
    if count < 2:
        raise ValueError("Need at least two complete blocks for this key size")
    bits = 0
    for first in range(count):
        for second in range(first + 1, count):
            left = data[first * key_size : (first + 1) * key_size]
            right = data[second * key_size : (second + 1) * key_size]
            bits += hamming_distance_manual(left, right)
    return bits, count * (count - 1) // 2 * key_size


def minimal_period(key: bytes) -> bytes:
    for size in range(1, len(key) + 1):
        if len(key) % size == 0 and all(
            value == key[index % size] for index, value in enumerate(key)
        ):
            return key[:size]
    return key


@dataclass(frozen=True)
class RepeatingXorResult:
    key: bytes
    plaintext: bytes
    score: int
    distance: Fraction


@dataclass(frozen=True)
class ManualRepeatingXorResult:
    key: bytes
    plaintext: bytes
    score: int
    distance_bits: int
    distance_bytes: int


def break_repeating_key_xor(
    ciphertext: bytes,
    *,
    min_key_size: int = 2,
    max_key_size: int = 40,
    candidates: int = 8,
    sample_blocks: int = 8,
) -> RepeatingXorResult:
    if (
        not 1 <= min_key_size <= max_key_size
        or candidates < 1
        or not 2 <= sample_blocks <= 256
    ):
        raise ValueError("Invalid key-size search parameters")
    sizes = range(min_key_size, min(max_key_size, len(ciphertext) // 2) + 1)
    ranked = sorted(
        (normalized_distance(ciphertext, size, sample_blocks=sample_blocks), size)
        for size in sizes
    )
    if not ranked:
        raise ValueError("Ciphertext is too short for the key-size search")
    answers = []
    for distance, size in ranked[:candidates]:
        key = minimal_period(
            bytes(
                break_single_byte_xor(ciphertext[column::size]).key
                for column in range(size)
            )
        )
        plaintext = repeating_key_xor(ciphertext, key)
        answers.append(
            RepeatingXorResult(key, plaintext, english_score(plaintext), distance)
        )
    return max(
        answers, key=lambda result: (result.score, -len(result.key), -result.distance)
    )


def break_repeating_key_xor_manual(
    ciphertext: bytes,
    *,
    min_key_size: int = 2,
    max_key_size: int = 40,
    candidates: int = 8,
    sample_blocks: int = 8,
) -> ManualRepeatingXorResult:
    if (
        not 1 <= min_key_size <= max_key_size
        or candidates < 1
        or not 2 <= sample_blocks <= 256
    ):
        raise ValueError("Invalid key-size search parameters")
    ranked: list[tuple[int, int, int]] = []  # bits, denominator, key size
    for size in range(min_key_size, min(max_key_size, len(ciphertext) // 2) + 1):
        bits, denominator = normalized_distance_manual(
            ciphertext, size, sample_blocks=sample_blocks
        )
        position = 0
        while position < len(ranked):
            previous_bits, previous_denominator, _ = ranked[position]
            if bits * previous_denominator < previous_bits * denominator:
                break
            position += 1
        ranked.insert(position, (bits, denominator, size))
        if len(ranked) > candidates:
            ranked.pop()
    if not ranked:
        raise ValueError("Ciphertext is too short for the key-size search")
    best: ManualRepeatingXorResult | None = None
    for bits, denominator, size in ranked:
        key = minimal_period(
            bytes(
                break_single_byte_xor_manual(ciphertext[column::size]).key
                for column in range(size)
            )
        )
        plaintext = repeating_key_xor(ciphertext, key)
        candidate = ManualRepeatingXorResult(
            key, plaintext, english_score(plaintext), bits, denominator
        )
        if best is None or (
            candidate.score > best.score
            or (
                candidate.score == best.score
                and (
                    len(candidate.key) < len(best.key)
                    or (
                        len(candidate.key) == len(best.key)
                        and candidate.distance_bits * best.distance_bytes
                        < best.distance_bits * candidate.distance_bytes
                    )
                )
            )
        ):
            best = candidate
    assert best is not None
    return best


def solve(path: Path = DATA / "6.txt") -> RepeatingXorResult:
    return break_repeating_key_xor(read_base64(path))


def solve_manual(path: Path = DATA / "6.txt") -> ManualRepeatingXorResult:
    encoded = path.read_text(encoding="ascii").replace("\r", "").replace("\n", "")
    return break_repeating_key_xor_manual(decode_base64_manual(encoded))


def challenge6() -> bool:
    result = solve()
    manual = solve_manual()
    return (
        hamming_distance(b"this is a test", b"wokka wokka!!!") == 37
        and hamming_distance_manual(b"this is a test", b"wokka wokka!!!") == 37
        and result.key == EXPECTED_KEY
        and sha256(result.plaintext).hexdigest() == EXPECTED_PLAINTEXT_SHA256
        and manual.key == result.key
        and manual.plaintext == result.plaintext
        and manual.score == result.score
        and manual.distance_bits * result.distance.denominator
        == result.distance.numerator * manual.distance_bytes
    )


def main() -> None:
    result = solve()
    if not challenge6():
        raise SystemExit("Challenge 6 failed")
    print("Key: " + result.key.decode("ascii"))
    print(result.plaintext.decode("ascii"), end="")


if __name__ == "__main__":
    main()
