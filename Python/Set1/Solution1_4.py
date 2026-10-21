"""Detect the most plausible single-byte XOR line without mixing text and bytes."""

from collections.abc import Iterable
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

from Python.data import DATA
from Python.Set1.Solution1_1 import decode_hex, decode_hex_manual
from Python.Set1.Solution1_3 import (
    SingleByteXorResult,
    break_single_byte_xor,
    break_single_byte_xor_manual,
)

EXPECTED_LINE_INDEX = 170  # Zero-based: line 171 in an editor.
EXPECTED_KEY = 0x35
EXPECTED_PLAINTEXT = b"Now that the party is jumping\n"


@dataclass(frozen=True)
class DetectedXor:
    line_index: int
    result: SingleByteXorResult


def detect_single_byte_xor(lines: Iterable[str]) -> DetectedXor:
    candidates = [
        DetectedXor(index, break_single_byte_xor(decode_hex(line)))
        for index, line in enumerate(lines)
    ]
    if not candidates:
        raise ValueError("Provide at least one nonempty ciphertext line")
    return max(
        candidates,
        key=lambda item: (
            Fraction(item.result.score, len(item.result.plaintext)),
            -item.line_index,
        ),
    )


def detect_single_byte_xor_manual(lines: Iterable[str]) -> DetectedXor:
    """Scan lines and keys, comparing mean scores by exact cross-products."""
    best: DetectedXor | None = None
    for index, line in enumerate(lines):
        result = break_single_byte_xor_manual(decode_hex_manual(line))
        candidate = DetectedXor(index, result)
        if best is None or (
            candidate.result.score * len(best.result.plaintext)
            > best.result.score * len(candidate.result.plaintext)
        ):
            best = candidate
    if best is None:
        raise ValueError("Provide at least one nonempty ciphertext line")
    return best


def solve(path: Path = DATA / "4.txt") -> DetectedXor:
    return detect_single_byte_xor(path.read_text(encoding="ascii").splitlines())


def solve_manual(path: Path = DATA / "4.txt") -> DetectedXor:
    return detect_single_byte_xor_manual(path.read_text(encoding="ascii").splitlines())


def challenge4() -> bool:
    detected = solve()
    return (
        detected.line_index == EXPECTED_LINE_INDEX
        and detected.result.key == EXPECTED_KEY
        and detected.result.plaintext == EXPECTED_PLAINTEXT
        and solve_manual() == detected
    )


def main() -> None:
    detected = solve()
    if not challenge4():
        raise SystemExit("Challenge 4 failed")
    print(f"Line: {detected.line_index + 1} (index {detected.line_index})")
    print(f"Key: 0x{detected.result.key:02x}")
    print(detected.result.plaintext.decode("ascii"), end="")


if __name__ == "__main__":
    main()
