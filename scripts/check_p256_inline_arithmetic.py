"""Compare complete literal inline word schedules with unwrapped integer sums."""

from __future__ import annotations

import json
import random
import sys
from datetime import UTC, datetime
from hashlib import sha256
from itertools import product

from _common import ROOT, entrypoint
from generate_p256_inline_programs import extract, render

SOURCES = (
    ".gitattributes",
    "data/research/go181/p256_asm_amd64.s",
    "data/research/go181/LICENSE",
    "data/research/go181/point-macros.json",
    "Python/Set8/p256_montgomery.py",
    "scripts/generate_p256_inline_programs.py",
    "scripts/check_p256_inline_arithmetic.py",
    "lean/P256InlinePrograms.lean",
)


def hashes() -> dict[str, str]:
    return {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8 import p256_montgomery as words

    before = hashes()
    manifest = json.loads((ROOT / SOURCES[3]).read_text(encoding="utf-8"))
    assert extract() == manifest
    assert (ROOT / SOURCES[-1]).read_text(encoding="utf-8") == render(manifest)
    prime, bound = words.PRIME, words.LIMB_MODULUS
    gap = bound - prime
    edges = sorted(
        {
            0,
            1,
            2,
            gap // 2,
            gap // 2 + 1,
            gap - 1,
            gap,
            prime // 2,
            prime // 2 + 1,
            prime - 1,
            prime,
            prime + 1,
            prime + gap // 2,
            prime + gap // 2 + 1,
            bound - 2,
            bound - 1,
        }
    )
    randomizer = random.Random(0xA3B19)
    pairs = sorted(
        set(product(edges, repeat=2))
        | {
            (randomizer.randrange(bound), randomizer.randrange(bound))
            for _ in range(512)
        }
    )
    values = sorted({value for pair in pairs for value in pair})

    def check(name, left, right):
        total = left + right if name == "p256AddInline" else 2 * left
        expected = total if total < prime else (total - prime) % bound
        actual = words.execute_program(
            manifest["programs"][name], left, right, record=True
        )
        assert actual.result == expected and 0 <= actual.result < bound
        assert actual.instructions == len(actual.trace) == 19
        assert all(
            0 <= value < words.RADIX for _, _, row in actual.trace for _, value in row
        )
        assert ((actual.result - total) % prime == 0) == (total < bound + prime)
        if total >= bound + prime:
            assert actual.result < gap and actual.result + gap == total % prime
        if left < prime and (name != "p256AddInline" or right < prime):
            assert actual.result == total % prime

    for left, right in pairs:
        check("p256AddInline", left, right)
    for value in values:
        check("p256MulBy2Inline", value, 0)
    assert hashes() == before
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        scope=(
            "Pure inline word/integer arithmetic; "
            "no point, protocol or native ABI execution."
        ),
        sourceSha256=before,
        programInstructions=38,
        addCases=len(pairs),
        doubleCases=len(values),
        totalProgramExecutions=len(pairs) + len(values),
        inputMatrixSha256=sha256(
            json.dumps(
                [[str(a), str(b)] for a, b in pairs], separators=(",", ":")
            ).encode()
        ).hexdigest(),
    )
    (ROOT / "docs/benchmarks/p256-inline-arithmetic-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"PASS {receipt['totalProgramExecutions']} inline word cases; "
        "all 38 source instructions"
    )


if __name__ == "__main__":
    entrypoint(main)
