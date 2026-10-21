"""Count equal aligned block pairs; repeated blocks are evidence of ECB."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from Python.data import DATA
from Python.Set1.Solution1_1 import decode_hex, decode_hex_manual
from Python.Set1.Solution1_2 import encode_hex_manual

EXPECTED_LINE_INDEX = 132
EXPECTED_HEX = (
    "d880619740a8a19b7840a8a31c810a3d08649af70dc06f4f"
    "d5d2d69c744cd283e2dd052f6b641dbf9d11b0348542bb57"
    "08649af70dc06f4fd5d2d69c744cd2839475c9dfdbc1d465"
    "97949d9c7e82bf5a08649af70dc06f4fd5d2d69c744cd283"
    "97a93eab8d6aecd566489154789a6b0308649af70dc06f4f"
    "d5d2d69c744cd283d403180c98c8f6db1f2a3f9c4040deb0"
    "ab51b29933f2c123c58386b06fba186a"
)


def repeated_block_pairs(ciphertext: bytes, block_size: int = 16) -> int:
    if block_size <= 0 or len(ciphertext) % block_size:
        raise ValueError("Use a positive block size and complete aligned blocks")
    counts = Counter(
        ciphertext[start : start + block_size]
        for start in range(0, len(ciphertext), block_size)
    )
    return sum(count * (count - 1) // 2 for count in counts.values())


def repeated_block_pairs_manual(ciphertext: bytes, block_size: int = 16) -> int:
    if block_size <= 0 or len(ciphertext) % block_size:
        raise ValueError("Use a positive block size and complete aligned blocks")
    pairs = 0
    for first in range(0, len(ciphertext), block_size):
        for second in range(first + block_size, len(ciphertext), block_size):
            if (
                ciphertext[first : first + block_size]
                == ciphertext[second : second + block_size]
            ):
                pairs += 1
    return pairs


@dataclass(frozen=True)
class EcbCandidate:
    line_index: int
    ciphertext: bytes
    collision_pairs: int


def detect_ecb(lines: Iterable[str]) -> list[EcbCandidate]:
    candidates = (
        EcbCandidate(index, data, repeated_block_pairs(data))
        for index, line in enumerate(lines)
        for data in [decode_hex(line)]
    )
    return sorted(
        (candidate for candidate in candidates if candidate.collision_pairs),
        key=lambda item: (-item.collision_pairs, item.line_index),
    )


def detect_ecb_manual(lines: Iterable[str]) -> list[EcbCandidate]:
    ranked: list[EcbCandidate] = []
    for index, line in enumerate(lines):
        data = decode_hex_manual(line)
        pairs = repeated_block_pairs_manual(data)
        if pairs == 0:
            continue
        candidate = EcbCandidate(index, data, pairs)
        position = 0
        while position < len(ranked) and ranked[position].collision_pairs >= pairs:
            position += 1
        ranked.insert(position, candidate)
    return ranked


def solve(path: Path = DATA / "8.txt") -> list[EcbCandidate]:
    return detect_ecb(path.read_text(encoding="ascii").splitlines())


def solve_manual(path: Path = DATA / "8.txt") -> list[EcbCandidate]:
    return detect_ecb_manual(path.read_text(encoding="ascii").splitlines())


def challenge8() -> bool:
    detected = solve()
    return (
        len(detected) == 1
        and detected[0].line_index == EXPECTED_LINE_INDEX
        and detected[0].collision_pairs == 6
        and detected[0].ciphertext.hex() == EXPECTED_HEX
        and encode_hex_manual(detected[0].ciphertext) == EXPECTED_HEX
        and solve_manual() == detected
    )


def main() -> None:
    if not challenge8():
        raise SystemExit("Challenge 8 failed")
    for candidate in solve():
        print(f"Line: {candidate.line_index + 1} (index {candidate.line_index})")
        print(f"Equal block pairs: {candidate.collision_pairs}")
        print(candidate.ciphertext.hex())


if __name__ == "__main__":
    main()
