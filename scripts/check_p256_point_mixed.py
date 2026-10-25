"""Check mixed arithmetic, actual retained words, signing and all SIMD branches."""

from __future__ import annotations

import json
import random
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from itertools import product

from _common import ROOT, entrypoint
from check_p256_point_add import V128, G, P, R, affine, affine_add, subtract, word
from generate_p256_mixed_algebra import NODES
from generate_p256_mixed_algebra import render as render_algebra
from generate_p256_mixed_field import render as render_field
from generate_p256_mixed_program import extract, render, render_output

SOURCES = (
    ".gitattributes",
    "data/research/go181/p256_asm_amd64.s",
    "data/research/go181/LICENSE",
    "data/research/go181/word-programs.json",
    "data/research/go181/point-macros.json",
    "data/research/go181/control-programs.json",
    "data/research/go181/point-mixed.json",
    "Python/Set8/p256_montgomery.py",
    "scripts/check_p256_point_add.py",
    "scripts/generate_p256_point_add.py",
    "scripts/generate_p256_add_algebra.py",
    "scripts/generate_p256_add_field.py",
    "scripts/generate_p256_point_double.py",
    "scripts/generate_p256_word_programs.py",
    "scripts/generate_p256_mixed_program.py",
    "scripts/generate_p256_mixed_algebra.py",
    "scripts/generate_p256_mixed_field.py",
    "scripts/check_p256_point_mixed.py",
    "lean/P256MixedProgram.lean",
    "lean/P256MixedOutputProgram.lean",
    "lean/P256MixedAlgebra.lean",
    "lean/P256MixedField.lean",
)


def hashes():
    return {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}


def raw_trace(left, right):
    def m(a, b):
        return word.reduction_reference(a * b)[0]

    x1, y1, z1 = left
    x2, y2 = right
    z1sqr = m(z1, z1)
    u2 = m(z1sqr, x2)
    h = subtract(u2, x1)
    zout = m(h, z1)
    z1cub = m(z1sqr, z1)
    s2 = m(z1cub, y2)
    r = subtract(s2, y1)
    rsqr, hsqr = m(r, r), m(h, h)
    hcub = m(hsqr, h)
    s1hcub = m(hcub, y1)
    v = m(x1, hsqr)
    v2 = 2 * v if 2 * v < P else (2 * v - P) % R
    xpartial = subtract(rsqr, v2)
    xout = subtract(xpartial, hcub)
    delta = subtract(v, xout)
    rtmp = m(delta, r)
    yout = subtract(rtmp, s1hcub)
    return dict(
        zip(
            (n[0] for n in NODES),
            (
                z1sqr,
                u2,
                h,
                zout,
                z1cub,
                s2,
                r,
                rsqr,
                hsqr,
                hcub,
                s1hcub,
                v,
                v2,
                xpartial,
                xout,
                delta,
                rtmp,
                yout,
            ),
            strict=True,
        )
    )


def safe_gates(left, t):
    return dict(
        h=left[0] <= t["u2"] + P,
        r=left[1] <= t["s2"] + P,
        v2=2 * t["v"] < R + P,
        xpartial=t["v2"] <= t["rsqr"] + P,
        xout=t["hcub"] <= t["xpartial"] + P,
        delta=t["xout"] <= t["v"] + P,
        yout=t["s1hcub"] <= t["rtmp"] + P,
    )


def output_tail(data, frame, selector, zero):
    registers = {i: (i + 1) * 0xDEADBEEF for i in range(16)}
    scalars, output = {}, {i: R - 1 for i in range(3)}
    v_mask, lane_mask = V128 - 1, (1 << 32) - 1
    one = sum(n << (64 * i) for i, n in enumerate(data["oneWords"]))
    for step in data["vectorSteps"]:
        kind = step["kind"]
        destination = step.get("destination")
        source = step.get("source")
        if kind == "flag":
            scalars[destination] = (
                selector if step["flag"] == "selector" else zero
            ) & lane_mask
        elif kind == "scalar":
            registers[destination] = scalars[source] & lane_mask
        elif kind in ("load", "constant"):
            value = one if kind == "constant" else frame[step["slot"]]
            registers[destination] = value >> (128 * step["half"]) & v_mask
        elif kind == "store":
            half, slot = step["half"], step["slot"]
            mask = v_mask << (128 * half)
            output[slot] = (output[slot] & ~mask) | (registers[source] << (128 * half))
        elif kind == "move":
            registers[destination] = registers[source]
        elif kind == "shuffle":
            lane = registers[source] & lane_mask
            registers[destination] = sum(lane << (32 * i) for i in range(4))
        elif kind == "equal":
            a, b = registers[destination], registers[source]
            registers[destination] = sum(
                lane_mask << (32 * i)
                for i in range(4)
                if a >> (32 * i) & lane_mask == b >> (32 * i) & lane_mask
            )
        elif kind == "xor":
            registers[destination] ^= registers[source]
        elif kind == "and":
            registers[destination] &= registers[source]
        elif kind == "andNot":
            registers[destination] = (registers[destination] ^ v_mask) & registers[
                source
            ]
        else:
            raise ValueError(kind)
        assert all(0 <= n < V128 for n in registers.values())
        assert all(0 <= n < R for n in output.values())
    return tuple(output[i] for i in range(3))


def main() -> None:
    before, data = hashes(), extract()
    assert (
        json.loads(
            (ROOT / "data/research/go181/point-mixed.json").read_text(encoding="utf8")
        )
        == data
    )
    for name, expected in (
        ("P256MixedProgram", render(data)),
        ("P256MixedOutputProgram", render_output(data)),
        ("P256MixedAlgebra", render_algebra()),
        ("P256MixedField", render_field()),
    ):
        assert (ROOT / f"lean/{name}.lean").read_text(encoding="utf8") == expected
    programs = (
        word.programs()
        | json.loads((ROOT / "data/research/go181/point-macros.json").read_text())[
            "programs"
        ]
    )
    control = json.loads(
        (ROOT / "data/research/go181/control-programs.json").read_text()
    )["programs"]
    programs["subtraction"] = control["subtraction"]
    names = dict(
        multiply="p256MulInternal",
        square="p256SqrInternal",
        subtract="subtraction",
        double="p256MulBy2Inline",
    )
    one = sum(n << (64 * i) for i, n in enumerate(data["oneWords"]))
    assert one == R % P
    edges = (0, 1, G - 1, G, P - 1, P, P + 1, R - 1)
    lefts, rights = list(product(edges, repeat=3)), list(product(edges, repeat=2))
    matrix = {(*p, *rights[(i * 13 + 7) % len(rights)]) for i, p in enumerate(lefts)}
    rng = random.Random(0xA3B418)
    matrix |= {tuple(rng.randrange(R) for _ in range(5)) for _ in range(128)}
    matrix |= {tuple(rng.randrange(P) for _ in range(5)) for _ in range(128)}
    curve = []
    for x in range(1, 1000):
        rhs = (x**3 - 3 * x + 5) % P
        y = pow(rhs, (P + 1) // 4, P)
        if y and y * y % P == rhs:
            curve.append((x, y))
        if len(curve) == 16:
            break

    def encoded(point, scale=1):
        if point is None:
            return 0, one, 0
        x, y = point
        return x * scale**2 * R % P, y * scale**3 * R % P, scale * R % P

    matrix |= {
        (*encoded(a, i % 7 + 1), *encoded(b)[:2])
        for i, (a, b) in enumerate(product(curve, repeat=2))
    }
    for i, point in enumerate(curve):
        matrix |= {
            (*encoded(point, i + 2), *encoded(point)[:2]),
            (*encoded(point, i + 3), *encoded((point[0], -point[1] % P))[:2]),
            (*encoded(None), *encoded(point)[:2]),
        }
    matrix |= {(*encoded((x, 0), 2), *encoded((x, 0))[:2]) for x in range(1, 5)}
    inverse, counts, failures = pow(R, -1, P), Counter(), Counter()
    signs = (0, 1, 1 << 32, (1 << 64) - 1)
    flags = (0, 1, 1 << 32, (1 << 32) + 1, (1 << 64) - 1)
    for case, values in enumerate(sorted(matrix)):
        left, right, sign = values[:3], values[3:], signs[case % len(signs)]
        neg = word.execute_program(
            control["negation"], right[1], sign=sign, record=True
        )
        signed_y = right[1] if sign == 0 else subtract(P, right[1])
        assert neg.result == signed_y and neg.instructions == 28
        signed_right = right[0], signed_y
        expected = raw_trace(left, signed_right)
        frame, banks, reached = dict(enumerate((*left, *signed_right))), {}, []
        for step in data["steps"]:
            kind = step["kind"]
            if kind == "load":
                banks[step["bank"]] = frame[step["slot"]]
            elif kind == "store":
                frame[step["slot"]] = banks[step["bank"]]
            elif kind == "copy":
                banks[step["destination"]] = banks[step["bank"]]
            else:
                operation = step["call"]
                previous_right = banks.get("right", 0)
                result = word.execute_program(
                    programs[names[operation]],
                    banks["left"],
                    previous_right,
                    record=True,
                )
                assert (
                    result.instructions
                    == len(result.trace)
                    == step["arithmeticInstructions"]
                )
                assert all(
                    0 <= n < word.RADIX for _, _, row in result.trace for _, n in row
                )
                retained = {}
                if operation == "multiply":
                    expected_words = {
                        r: previous_right >> (64 * i) & word.MASK
                        for i, r in enumerate(("R14", "R15", "DI", "SI"))
                    }
                    assert all(
                        all(dict(row)[r] == n for r, n in expected_words.items())
                        for _, _, row in result.trace
                    )
                    retained = {"right": previous_right}
                    counts["retainedMultiplyCalls"] += 1
                banks = retained | {
                    "right" if operation == "double" else "left": result.result
                }
                reached.append(result.result)
            assert all(0 <= n < R for group in (frame, banks) for n in group.values())
        assert dict(zip((n[0] for n in NODES), reached, strict=True)) == expected
        core = tuple(frame[i] for i in (5, 6, 7))
        gates = safe_gates(left, expected)
        failures.update(k for k, valid in gates.items() if not valid)
        counts["safeFieldCases" if all(gates.values()) else "unsafeRawCases"] += 1
        for selector, zero in product(flags, repeat=2):
            actual = output_tail(data, frame, selector, zero)
            chosen = (
                (*signed_right, one)
                if zero % (1 << 32) == 0
                else left
                if selector % (1 << 32) == 0
                else core
            )
            assert actual == chosen
            counts["outputSelections"] += 1
        if all(gates.values()):
            x1, y1, z1 = (n * inverse % P for n in left)
            x2, y2 = (n * inverse % P for n in signed_right)
            h, r = (x2 * z1**2 - x1) % P, (y2 * z1**3 - y1) % P
            v = x1 * h * h % P
            x = (r * r - 2 * v - h**3) % P
            decoded = tuple(n * inverse % P for n in core)
            assert decoded == (x, (r * (v - x) - y1 * h**3) % P, z1 * h % P)
            a, b = affine((x1, y1, z1)), (x2, y2)
            host = (
                b
                if not z1
                else (None if r else affine_add(a, a))
                if not h
                else affine_add(a, b)
            )
            domain = bool(z1 and (h or r or not y1))
            assert (affine(decoded) == host) == domain
            on_curve = all(
                q is None or (q[1] ** 2 - q[0] ** 3 + 3 * q[0] - 5) % P == 0
                for q in (a, b)
            )
            if on_curve:
                if domain:
                    assert affine(decoded) == affine_add(a, b)
                    counts["validGroupCases"] += 1
                    counts["oppositeCases"] += bool(not h and r)
                else:
                    assert affine(decoded) is None and affine_add(a, b) is not None
                    counts[
                        "infinityFailureControls"
                        if a is None
                        else "coincidentFailureControls"
                    ] += 1
    assert all(
        counts[n]
        for n in (
            "validGroupCases",
            "oppositeCases",
            "coincidentFailureControls",
            "infinityFailureControls",
        )
    )
    assert hashes() == before
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=before,
        scope=(
            "Pure deterministic mixed-add arithmetic, signing, SIMD selection "
            "and exact geometric domain."
        ),
        cases=len(matrix),
        flags=list(map(str, flags)),
        signs=list(map(str, signs)),
        **counts,
        failedRangeGates=dict(failures),
        sourceSteps=len(data["steps"]),
        vectorSteps=len(data["vectorSteps"]),
        arithmeticInstructionsPerCase=1738,
        sourceWordTransfersPerCase=120,
        signedValueInstructionsPerCase=1969,
        totalOutputInstructions=counts["outputSelections"] * 75,
    )
    (ROOT / "docs/benchmarks/p256-point-mixed-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print(
        f"PASS {len(matrix)} mixed additions; "
        f"{counts['outputSelections']} selections; "
        f"{counts['validGroupCases']} group cases"
    )


if __name__ == "__main__":
    entrypoint(main)
