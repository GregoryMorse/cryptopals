"""Check literal subtraction and conditional-negation integer semantics."""

from __future__ import annotations

import json
import random
import sys
from datetime import UTC, datetime
from hashlib import sha256
from importlib import import_module
from itertools import product

from _common import ROOT, entrypoint
from generate_p256_control_programs import extract, render

sys.path.insert(0, str(ROOT / "Python"))
words = import_module("Set8.p256_montgomery")
SOURCES = (
    "data/research/go181/p256_asm_amd64.s",
    "data/research/go181/LICENSE",
    "data/research/go181/control-programs.json",
    "lean/P256SubProgram.lean",
    "lean/P256NegProgram.lean",
    "Python/Set8/p256_montgomery.py",
    "scripts/generate_p256_control_programs.py",
    "scripts/check_p256_control_arithmetic.py",
    ".gitattributes",
)


def hashes():
    return {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}


def main() -> None:
    before = hashes()
    data = extract()
    assert json.loads((ROOT / SOURCES[2]).read_text(encoding="utf-8")) == data
    for key, module in (
        ("subtraction", "P256SubProgram"),
        ("negation", "P256NegProgram"),
    ):
        assert (ROOT / f"lean/{module}.lean").read_text(encoding="utf-8") == render(
            data, key
        )
    bound, prime = words.LIMB_MODULUS, words.PRIME
    gap = bound - prime
    edges = {
        0,
        1,
        2,
        gap - 1,
        gap,
        gap + 1,
        prime - gap - 1,
        prime - gap,
        prime - gap + 1,
        prime - 1,
        prime,
        prime + 1,
        prime + 2,
        bound - 2,
        bound - 1,
    }
    randomizer = random.Random(0xA3B28)
    pairs = sorted(
        set(product(edges, repeat=2))
        | {
            (randomizer.randrange(bound), randomizer.randrange(bound))
            for _ in range(1024)
        }
    )
    values = sorted({value for pair in pairs for value in pair})

    def subtract(left, right):
        if right <= left:
            difference = left - right
            return difference + prime if difference < gap else difference
        return left + prime - right if right <= left + prime else bound + left - right

    def run(name, left, right=0, sign=0):
        program = data["programs"][name]
        result = words.execute_program(program, left, right, sign=sign, record=True)
        assert result.instructions == len(result.trace) == program["instructionCount"]
        assert 0 <= result.result < bound
        assert all(0 <= n < words.RADIX for _, _, row in result.trace for _, n in row)
        return result.result

    for left, right in pairs:
        actual = run("subtraction", left, right)
        assert actual == subtract(left, right)
        assert ((actual - left + right) % prime == 0) == (right <= left + prime)
    for value, sign in product(values, (0, 1, 2, words.MASK)):
        actual = run("negation", value, sign=sign)
        assert actual == (value if sign == 0 else subtract(prime, value))
        assert actual % prime == (value if sign == 0 else -value) % prime
        if value == 0 and sign == 1:
            assert actual == prime
    assert hashes() == before
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        scope=(
            "Pure literal subtraction/conditional-negation arithmetic, "
            "including all raw ranges."
        ),
        sourceSha256=before,
        programInstructions=47,
        subtractionCases=len(pairs),
        negationCases=4 * len(values),
        totalProgramExecutions=len(pairs) + 4 * len(values),
        inputMatrixSha256=sha256(
            json.dumps(
                [[str(a), str(b)] for a, b in pairs], separators=(",", ":")
            ).encode()
        ).hexdigest(),
    )
    (ROOT / "docs/benchmarks/p256-control-arithmetic-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"PASS {receipt['totalProgramExecutions']} subtraction/negation cases; "
        "all 47 source instructions"
    )


if __name__ == "__main__":
    entrypoint(main)
