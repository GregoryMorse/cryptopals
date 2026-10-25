"""Check the literal conditional halver against independent integer arithmetic."""

from __future__ import annotations

import json
import random
import sys
from datetime import UTC, datetime
from hashlib import sha256
from importlib import import_module

from _common import ROOT, entrypoint
from generate_p256_half_program import extract, render

sys.path.insert(0, str(ROOT / "Python"))
words = import_module("Set8.p256_montgomery")

SOURCES = (
    "data/research/go181/p256_asm_amd64.s",
    "data/research/go181/LICENSE",
    "data/research/go181/half-program.json",
    "lean/P256HalfProgram.lean",
    "Python/Set8/p256_montgomery.py",
    "scripts/generate_p256_half_program.py",
    "scripts/check_p256_half_arithmetic.py",
    ".gitattributes",
)


def hashes() -> dict[str, str]:
    return {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}


def main() -> None:
    before = hashes()
    manifest = extract()
    assert json.loads((ROOT / SOURCES[2]).read_text(encoding="utf-8")) == manifest
    assert (ROOT / SOURCES[3]).read_text(encoding="utf-8") == render(manifest)
    bound, prime = words.LIMB_MODULUS, words.PRIME
    gap = bound - prime
    edges = {
        0,
        1,
        2,
        3,
        gap - 1,
        gap,
        gap + 1,
        prime - 2,
        prime - 1,
        prime,
        prime + 1,
        prime + 2,
        bound - 2,
        bound - 1,
    }
    for bit in range(256):
        edges.update({1 << bit, (1 << bit) - 1, (1 << bit) + 1})
    randomizer = random.Random(0xA3B20)
    values = sorted(edges | {randomizer.randrange(bound) for _ in range(1024)})
    for value in values:
        expected = (value + (prime if value & 1 else 0)) // 2
        actual = words.execute_program(manifest["program"], value, record=True)
        assert actual.result == expected and 0 <= actual.result < bound
        assert 2 * actual.result % prime == value % prime
        assert actual.instructions == len(actual.trace) == 20
        assert all(0 <= n < words.RADIX for _, _, row in actual.trace for _, n in row)
        if value < prime:
            assert actual.result < prime
    # This control is intentionally noncanonical, and must remain so.
    assert words.execute_program(manifest["program"], prime + 2).result == prime + 1
    assert hashes() == before
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        scope=(
            "Pure conditional-halving word/integer arithmetic; "
            "no point or protocol execution."
        ),
        sourceSha256=before,
        programInstructions=20,
        totalProgramExecutions=len(values),
        inputMatrixSha256=sha256(
            json.dumps([str(n) for n in values], separators=(",", ":")).encode()
        ).hexdigest(),
    )
    (ROOT / "docs/benchmarks/p256-half-arithmetic-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(f"PASS {len(values)} conditional-halving cases; all 20 source instructions")


if __name__ == "__main__":
    entrypoint(main)
