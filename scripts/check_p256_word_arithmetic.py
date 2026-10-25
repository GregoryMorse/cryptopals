"""Compare pinned word schedules with unwrapped integer arithmetic only.

This is deterministic regression evidence, separate from the Lean proofs
of the normalized algorithm and all five complete literal word schedules.
No historical binary, point formula, protocol or recovery routine executes.
"""

from __future__ import annotations

import json
import random
import sys
from datetime import UTC, datetime
from hashlib import sha256
from itertools import product

from _common import ROOT, entrypoint
from generate_p256_internal_mul_lean import render
from generate_p256_public_lean import render as render_public
from generate_p256_public_lean import render_layouts
from generate_p256_square_lean import render as render_square
from generate_p256_square_lean import render_renamings
from generate_p256_word_programs import SOURCE_HASH, extract

SOURCES = (
    ".gitattributes",
    "data/research/go181/p256_asm_amd64.s",
    "data/research/go181/LICENSE",
    "data/research/go181/word-programs.json",
    "Python/Set8/p256_montgomery.py",
    "scripts/generate_p256_word_programs.py",
    "scripts/check_p256_word_arithmetic.py",
    "scripts/generate_p256_internal_mul_lean.py",
    "lean/P256InternalMulProgram.lean",
    "scripts/generate_p256_square_lean.py",
    "lean/P256InternalSquareProgram.lean",
    "lean/P256PublicSquareProgram.lean",
    "lean/P256SquareRenamings.lean",
    "scripts/generate_p256_public_lean.py",
    "lean/P256DecodeProgram.lean",
    "lean/P256PublicMulProgram.lean",
    "lean/P256PublicRenamings.lean",
)


def hashes() -> dict[str, str]:
    return {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8 import p256_montgomery as words

    before = hashes()
    assert before["data/research/go181/p256_asm_amd64.s"] == SOURCE_HASH
    manifest = json.loads((ROOT / SOURCES[3]).read_text(encoding="utf-8"))
    assert manifest["sourceSha256"] == SOURCE_HASH
    assert (
        extract((ROOT / SOURCES[1]).read_text(encoding="utf-8")) == manifest["programs"]
    )
    assert (ROOT / "lean/P256InternalMulProgram.lean").read_text(
        encoding="utf-8"
    ) == render()
    for variant, module in (
        ("Internal", "P256InternalSquareProgram"),
        ("Public", "P256PublicSquareProgram"),
    ):
        assert (ROOT / f"lean/{module}.lean").read_text(
            encoding="utf-8"
        ) == render_square(variant)
    assert (ROOT / "lean/P256SquareRenamings.lean").read_text(
        encoding="utf-8"
    ) == render_renamings()
    for variant, module in (
        ("Decode", "P256DecodeProgram"),
        ("PublicMul", "P256PublicMulProgram"),
    ):
        assert (ROOT / f"lean/{module}.lean").read_text(
            encoding="utf-8"
        ) == render_public(variant)
    assert (ROOT / "lean/P256PublicRenamings.lean").read_text(
        encoding="utf-8"
    ) == render_layouts()
    prime, bound = words.PRIME, words.LIMB_MODULUS
    gap = bound - prime
    quotient = bound // gap
    remainder = bound - quotient * gap
    boundary = (bound - 1, bound - remainder)
    edges = sorted(
        {
            0,
            1,
            2,
            gap - 1,
            gap,
            gap + 1,
            prime - 1,
            prime,
            prime + 1,
            bound - 2,
            bound - 1,
            boundary[1],
            remainder,
        }
    )
    randomizer = random.Random(0x256A3A)
    pairs = sorted(
        set(product(edges, repeat=2))
        | {boundary}
        | {
            (randomizer.randrange(prime), randomizer.randrange(prime))
            for _ in range(256)
        }
        | {
            (randomizer.randrange(bound), randomizer.randrange(bound))
            for _ in range(256)
        }
    )
    values = sorted({value for pair in pairs for value in pair})
    matrix = json.dumps([[str(a), str(b)] for a, b in pairs], separators=(",", ":"))
    counts = {}
    for name in ("p256Mul", "p256MulInternal"):
        for a, b in pairs:
            expected, _ = words.reduction_reference(a * b)
            actual = words.execute(name, a, b).result
            assert actual == expected, (name, a, b)
            assert (bound * actual - a * b) % prime == 0
            assert 0 <= actual < bound
            if a < prime and b < prime:
                assert actual < prime
        counts[name] = len(pairs)
    for name in ("p256Sqr", "p256SqrInternal"):
        for value in values:
            expected, _ = words.reduction_reference(value * value)
            actual = words.execute(name, value).result
            assert actual == expected, (name, value)
            assert (bound * actual - value * value) % prime == 0
            if value < prime:
                assert actual < prime
        counts[name] = len(values)
    for value in values:
        expected, _ = words.reduction_reference(value)
        actual = words.decode(value)
        assert actual == expected and actual < prime
        assert (bound * actual - value) % prime == 0
    counts["p256FromMont"] = len(values)
    for name, program in manifest["programs"].items():
        trace = words.execute(name, *boundary, record=True)
        assert len(trace.trace) == program["instructionCount"]
        assert all(
            0 <= value < words.RADIX
            for _, _, registers in trace.trace
            for _, value in registers
        )
        zero_bp = [
            step["sourceLine"]
            for step in program["instructions"]
            if step["op"] == "MOVQ"
            and step["args"] == [["immediate", "0"], ["register", "BP"]]
        ]
        for line in zero_bp:
            index = next(i for i, item in enumerate(trace.trace) if item[0] == line)
            assert not trace.trace[index - 1][1] and not trace.trace[index][1]
    raw_output = words.multiply(*boundary)
    assert quotient == (1 << 32) + 1 and raw_output == bound - remainder - quotient
    assert raw_output >= prime
    for a, b in ((-1, 0), (bound, 0), (0, -1), (0, bound)):
        try:
            words.multiply(a, b)
        except ValueError:
            pass
        else:
            raise AssertionError("out-of-word-domain operand accepted")
    assert hashes() == before
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        scope=(
            "Pure word/integer arithmetic regression; no point, protocol, "
            "native ABI or general literal-refinement proof."
        ),
        sourceSha256=before,
        inputMatrixSha256=sha256(matrix.encode()).hexdigest(),
        pairs=len(pairs),
        scalarInputs=len(values),
        programCases=counts,
        totalProgramExecutions=sum(counts.values()),
        sourceInstructions=sum(
            p["instructionCount"] for p in manifest["programs"].values()
        ),
        boundary=dict(
            left=str(boundary[0]),
            right=str(boundary[1]),
            output=str(raw_output),
            canonical=False,
        ),
    )
    (ROOT / "docs/benchmarks/p256-word-arithmetic-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"PASS {receipt['totalProgramExecutions']} word-program arithmetic cases; "
        "five schedules, 624 instructions"
    )


if __name__ == "__main__":
    entrypoint(main)
