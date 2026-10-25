"""Independently check the full source schedule, raw trace and field double."""

from __future__ import annotations

import json
import random
import sys
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from importlib import import_module
from itertools import product

from _common import ROOT, entrypoint
from generate_p256_field_prime import certificate
from generate_p256_field_prime import render as render_prime
from generate_p256_point_double import extract, render

sys.path.insert(0, str(ROOT / "Python"))
word = import_module("Set8.p256_montgomery")
P, R, G = word.PRIME, word.LIMB_MODULUS, word.LIMB_MODULUS - word.PRIME
NAMES = (
    "z2",
    "mplus",
    "zy",
    "zout",
    "mminus",
    "m0",
    "m2",
    "m",
    "y2",
    "s0",
    "yfour",
    "yhalf",
    "s",
    "s2",
    "msq",
    "xout",
    "delta",
    "ytmp",
    "yout",
)
SOURCES = (
    ".gitattributes",
    "data/research/go181/p256_asm_amd64.s",
    "data/research/go181/LICENSE",
    "data/research/go181/word-programs.json",
    "data/research/go181/point-macros.json",
    "data/research/go181/half-program.json",
    "data/research/go181/point-double.json",
    "data/research/go181/control-programs.json",
    "Python/Set8/p256_montgomery.py",
    "lean/P256DoubleProgram.lean",
    "scripts/generate_p256_point_double.py",
    "scripts/check_p256_point_double.py",
    "scripts/generate_p256_half_program.py",
    "scripts/generate_p256_inline_programs.py",
    "scripts/generate_p256_control_programs.py",
    "scripts/generate_p256_word_programs.py",
    "scripts/generate_p256_internal_mul_lean.py",
    "data/research/go181/p256-field-primality.json",
    "scripts/generate_p256_field_prime.py",
    "lean/P256FieldPrime.lean",
)


def hashes():
    return {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}


def add(a, b):
    total = a + b
    return total if total < P else (total - P) % R


def subtract(a, b):
    if b <= a:
        d = a - b
        return d + P if d < G else d
    return a + P - b if b <= a + P else R + a - b


def raw_trace(x, y, z):
    def multiply(a, b):
        return word.reduction_reference(a * b)[0]

    z2 = multiply(z, z)
    mplus = add(z2, x)
    zy = multiply(z, y)
    zout = add(zy, zy)
    mminus = subtract(x, z2)
    m0 = multiply(mminus, mplus)
    m2 = add(m0, m0)
    m = add(m0, m2)
    y2 = add(y, y)
    s0 = multiply(y2, y2)
    yfour = multiply(s0, s0)
    yhalf = (yfour + (P if yfour % 2 else 0)) // 2
    s = multiply(x, s0)
    s2 = add(s, s)
    msq = multiply(m, m)
    xout = subtract(msq, s2)
    delta = subtract(s, xout)
    ytmp = multiply(delta, m)
    yout = subtract(ytmp, yhalf)
    return dict(
        zip(
            NAMES,
            (
                z2,
                mplus,
                zy,
                zout,
                mminus,
                m0,
                m2,
                m,
                y2,
                s0,
                yfour,
                yhalf,
                s,
                s2,
                msq,
                xout,
                delta,
                ytmp,
                yout,
            ),
            strict=True,
        )
    )


def safe_gates(x, y, t):
    return dict(
        mplus=t["z2"] + x < R + P,
        zout=2 * t["zy"] < R + P,
        mminus=t["z2"] <= x + P,
        m2=2 * t["m0"] < R + P,
        m=t["m0"] + t["m2"] < R + P,
        y2=2 * y < R + P,
        s2=2 * t["s"] < R + P,
        xout=t["s2"] <= t["msq"] + P,
        delta=t["xout"] <= t["s"] + P,
        yout=t["yhalf"] <= t["ytmp"] + P,
    )


def main() -> None:
    before = hashes()
    data = extract()
    assert (ROOT / "lean/P256FieldPrime.lean").read_text(
        encoding="utf-8"
    ) == render_prime(certificate())
    assert (
        json.loads(
            (ROOT / "data/research/go181/point-double.json").read_text(encoding="utf-8")
        )
        == data
    )
    assert (ROOT / "lean/P256DoubleProgram.lean").read_text(encoding="utf-8") == render(
        data
    )
    programs = (
        word.programs()
        | json.loads(
            (ROOT / "data/research/go181/point-macros.json").read_text(encoding="utf-8")
        )["programs"]
    )
    programs["half"] = json.loads(
        (ROOT / "data/research/go181/half-program.json").read_text(encoding="utf-8")
    )["program"]
    programs["subtract"] = json.loads(
        (ROOT / "data/research/go181/control-programs.json").read_text(encoding="utf-8")
    )["programs"]["subtraction"]
    program_names = dict(
        multiply="p256MulInternal",
        square="p256SqrInternal",
        add="p256AddInline",
        double="p256MulBy2Inline",
        subtract="subtract",
        half="half",
    )
    edges = (0, 1, G - 1, G, P - 1, P, P + 1, R - 1)
    rng = random.Random(0xA3B219)
    matrix = sorted(
        set(product(edges, repeat=3))
        | {tuple(rng.randrange(R) for _ in range(3)) for _ in range(256)}
        | {tuple(rng.randrange(P) for _ in range(3)) for _ in range(128)}
        | {tuple(n * R % P for n in point) for point in product(range(4), repeat=3)}
    )
    safe_count = arithmetic = transfers = 0
    failed_gates = Counter()
    # Efficient modular inverse is independent reference-only field decoding.
    inverse = pow(R, -1, P)
    for x, y, z in matrix:
        expected = raw_trace(x, y, z)
        frame = dict(enumerate((x, y, z)))
        banks, output, reached = {}, {}, []
        count = moved = 0
        for step in data["steps"]:
            kind = step["kind"]
            if kind == "load":
                banks[step["bank"]] = frame[step["slot"]]
            elif kind == "store":
                frame[step["slot"]] = banks[step["bank"]]
            elif kind == "copy":
                banks[step["destination"]] = banks[step["bank"]]
            elif kind == "output":
                output[step["slot"]] = banks[step["bank"]]
            else:
                program = programs[program_names[step["call"]]]
                result = word.execute_program(
                    program, banks["left"], banks.get("right", 0), record=True
                )
                assert (
                    result.instructions
                    == len(result.trace)
                    == step["arithmeticInstructions"]
                )
                assert all(
                    0 <= n < word.RADIX for _, _, row in result.trace for _, n in row
                )
                reached.append(result.result)
                banks = {
                    "right"
                    if step["call"] in ("add", "double")
                    else "left": result.result
                }
            count += step["arithmeticInstructions"]
            moved += step["wordTransfers"]
            assert all(
                0 <= n < R for group in (banks, frame, output) for n in group.values()
            )
        assert dict(zip(NAMES, reached, strict=True)) == expected
        assert output == {0: expected["xout"], 1: expected["yout"], 2: expected["zout"]}
        assert frame == {
            0: x,
            1: expected["yhalf"],
            2: z,
            3: expected["s"],
            4: expected["m"],
            5: expected["z2"],
            6: expected["s2"],
        }
        assert count == 1310 and moved == 116
        gates = safe_gates(x, y, expected)
        failed_gates.update(name for name, passed in gates.items() if not passed)
        if all(gates.values()):
            safe_count += 1
            a, b, c = (n * inverse % P for n in (x, y, z))
            yy = b * b % P
            ss = 4 * a * yy % P
            mm = 3 * (a * a - c**4) % P
            xx = (mm * mm - 2 * ss) % P
            reference = (xx, (mm * (ss - xx) - 8 * yy * yy) % P, 2 * b * c % P)
            assert tuple(output[i] * inverse % P for i in range(3)) == reference
        arithmetic += count
        transfers += moved
    # A bounded raw ordinate near R necessarily trips the y-doubling gate.
    assert not safe_gates(0, R - 1, raw_trace(0, R - 1, 0))["y2"]
    assert safe_count and failed_gates
    assert hashes() == before
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        scope=(
            "Pure complete point-doubling arithmetic and dataflow; "
            "no native ABI or protocol execution."
        ),
        sourceSha256=before,
        cases=len(matrix),
        safeFieldCases=safe_count,
        unsafeRawCases=len(matrix) - safe_count,
        failedRangeGates=dict(failed_gates),
        scheduleSteps=48,
        primitiveCallsPerCase=19,
        arithmeticInstructionsPerCase=1310,
        wordTransfersPerCase=116,
        totalArithmeticInstructions=arithmetic,
        totalWordTransfers=transfers,
        inputMatrixSha256=sha256(
            json.dumps(
                [[str(n) for n in point] for point in matrix], separators=(",", ":")
            ).encode()
        ).hexdigest(),
    )
    (ROOT / "docs/benchmarks/p256-point-double-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"PASS {len(matrix)} complete point doubles, {safe_count} safe field cases, "
        f"{arithmetic} literal arithmetic instructions"
    )


if __name__ == "__main__":
    entrypoint(main)
