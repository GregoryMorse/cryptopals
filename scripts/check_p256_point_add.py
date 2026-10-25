"""Check full-add source arithmetic, both vector halves and exceptional geometry."""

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
from generate_p256_add_algebra import NODES
from generate_p256_add_algebra import render as render_algebra
from generate_p256_add_field import render as render_field
from generate_p256_point_add import extract, render

sys.path.insert(0, str(ROOT / "Python"))
word = import_module("Set8.p256_montgomery")
P, R, G, V128 = word.PRIME, word.LIMB_MODULUS, word.LIMB_MODULUS - word.PRIME, 1 << 128
SOURCES = (
    ".gitattributes",
    "data/research/go181/p256_asm_amd64.s",
    "data/research/go181/LICENSE",
    "data/research/go181/word-programs.json",
    "data/research/go181/point-macros.json",
    "data/research/go181/control-programs.json",
    "data/research/go181/point-add.json",
    "Python/Set8/p256_montgomery.py",
    "lean/P256AddProgram.lean",
    "lean/P256AddAlgebra.lean",
    "lean/P256AddField.lean",
    "scripts/generate_p256_point_add.py",
    "scripts/generate_p256_add_algebra.py",
    "scripts/generate_p256_add_field.py",
    "scripts/check_p256_point_add.py",
    "scripts/generate_p256_point_double.py",
    "scripts/generate_p256_half_program.py",
    "scripts/generate_p256_internal_mul_lean.py",
    "scripts/generate_p256_word_programs.py",
)


def hashes():
    return {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}


def subtract(a, b):
    if b <= a:
        d = a - b
        return d + P if d < G else d
    return a + P - b if b <= a + P else R + a - b


def raw_trace(left, right):
    def m(a, b):
        return word.reduction_reference(a * b)[0]

    x1, y1, z1 = left
    x2, y2, z2 = right
    z2sqr = m(z2, z2)
    z2cub = m(z2sqr, z2)
    s1 = m(z2cub, y1)
    z1sqr = m(z1, z1)
    z1cub = m(z1sqr, z1)
    s2 = m(z1cub, y2)
    r = subtract(s2, s1)
    u1, u2 = m(z2sqr, x1), m(z1sqr, x2)
    h = subtract(u2, u1)
    rsqr, hsqr = m(r, r), m(h, h)
    hcub = m(hsqr, h)
    s1hcub = m(hcub, s1)
    z12 = m(z1, z2)
    zout = m(z12, h)
    v = m(hsqr, u1)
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
                z2sqr,
                z2cub,
                s1,
                z1sqr,
                z1cub,
                s2,
                r,
                u1,
                u2,
                h,
                rsqr,
                hsqr,
                hcub,
                s1hcub,
                z12,
                zout,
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


def safe_gates(t):
    return dict(
        r=t["s1"] <= t["s2"] + P,
        h=t["u1"] <= t["u2"] + P,
        v2=2 * t["v"] < R + P,
        xpartial=t["v2"] <= t["rsqr"] + P,
        xout=t["hcub"] <= t["xpartial"] + P,
        delta=t["xout"] <= t["v"] + P,
        yout=t["s1hcub"] <= t["rtmp"] + P,
    )


def affine(point):
    x, y, z = point
    if z == 0:
        return None
    inverse = pow(z, -1, P)
    return x * inverse**2 % P, y * inverse**3 % P


def affine_add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        slope = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P) % P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x = (slope * slope - x1 - x2) % P
    return x, (slope * (x1 - x) - y1) % P


def main() -> None:
    before = hashes()
    data = extract()
    assert (
        json.loads(
            (ROOT / "data/research/go181/point-add.json").read_text(encoding="utf-8")
        )
        == data
    )
    for name, expected in (
        ("P256AddProgram", render(data)),
        ("P256AddAlgebra", render_algebra()),
        ("P256AddField", render_field()),
    ):
        assert (ROOT / f"lean/{name}.lean").read_text(encoding="utf-8") == expected
    programs = (
        word.programs()
        | json.loads(
            (ROOT / "data/research/go181/point-macros.json").read_text(encoding="utf-8")
        )["programs"]
    )
    programs["subtraction"] = json.loads(
        (ROOT / "data/research/go181/control-programs.json").read_text(encoding="utf-8")
    )["programs"]["subtraction"]
    program_names = dict(
        multiply="p256MulInternal",
        square="p256SqrInternal",
        subtract="subtraction",
        double="p256MulBy2Inline",
    )
    inverse = pow(R, -1, P)
    assert R * inverse % P == 1
    edges = (0, 1, G - 1, G, P - 1, P, P + 1, R - 1)
    points = list(product(edges, repeat=3))
    matrix = {(*p, *points[(i * 137 + 61) % len(points)]) for i, p in enumerate(points)}
    rng = random.Random(0xA3B323)
    matrix |= {tuple(rng.randrange(R) for _ in range(6)) for _ in range(128)}
    matrix |= {tuple(rng.randrange(P) for _ in range(6)) for _ in range(128)}
    # A nonsingular test curve y^2=x^3-3x+5; efficient powers are reference-only.
    curve_points = []
    for x in range(1, 1000):
        rhs = (x**3 - 3 * x + 5) % P
        y = pow(rhs, (P + 1) // 4, P)
        if y and y * y % P == rhs:
            curve_points.append((x, y))
        if len(curve_points) == 16:
            break
    assert len(curve_points) == 16

    def encoded(point, scale=1):
        if point is None:
            return 0, G, 0
        x, y = point
        return x * scale**2 * R % P, y * scale**3 * R % P, scale * R % P

    matrix |= {(*encoded(a), *encoded(b)) for a, b in product(curve_points, repeat=2)}
    for i, a in enumerate(curve_points):
        for b in (None, (a[0], -a[1] % P), a):
            matrix.add((*encoded(a, i + 2), *encoded(b, i + 3)))
        matrix.add((*encoded(None), *encoded(a)))
    for x in range(1, 5):
        matrix.add((*encoded((x, 0)), *encoded((x, 0), 2)))
    matrix = sorted(matrix)
    safe_count = total_arithmetic = total_mov = valid_group = excluded_equal = (
        excluded_infinity
    ) = opposite = 0
    failures = Counter()
    for values in matrix:
        left, right = values[:3], values[3:]
        expected = raw_trace(left, right)
        frame, banks, reached = dict(enumerate(values)), {}, []
        arithmetic = moved = 0
        for step in data["steps"]:
            kind = step["kind"]
            if kind == "load":
                banks[step["bank"]] = frame[step["slot"]]
            elif kind == "store":
                frame[step["slot"]] = banks[step["bank"]]
            elif kind == "copy":
                banks[step["destination"]] = banks[step["bank"]]
            else:
                result = word.execute_program(
                    programs[program_names[step["call"]]],
                    banks["left"],
                    banks.get("right", 0),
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
                reached.append(result.result)
                banks = {"right" if step["call"] == "double" else "left": result.result}
            arithmetic += step["arithmeticInstructions"]
            moved += step["wordTransfers"]
            assert all(0 <= n < R for group in (frame, banks) for n in group.values())
        assert dict(zip((n[0] for n in NODES), reached, strict=True)) == expected
        assert tuple(frame[i] for i in (6, 7, 8)) == (
            expected["xout"],
            expected["yout"],
            expected["zout"],
        )
        registers, output = {}, {0: 0, 1: 0, 2: 0}
        for step in data["vectorSteps"]:
            index = step["register"]
            half, slot = step["half"], step["slot"]
            if step["kind"] == "load":
                registers[index] = frame[slot] >> (128 * half) & (V128 - 1)
            else:
                assert 0 <= registers[index] < V128
                mask = (V128 - 1) << (128 * half)
                output[slot] = (output[slot] & ~mask) | (
                    registers[index] << (128 * half)
                )
            assert all(0 <= n < V128 for n in registers.values())
            assert all(0 <= n < R for n in output.values())
        assert tuple(output[i] for i in range(3)) == tuple(frame[i] for i in (6, 7, 8))
        assert arithmetic == 2481 and moved == 172
        gates = safe_gates(expected)
        failures.update(n for n, passed in gates.items() if not passed)
        if all(gates.values()):
            safe_count += 1
            x1, y1, z1, x2, y2, z2 = (n * inverse % P for n in values)
            u1, u2 = x1 * z2**2 % P, x2 * z1**2 % P
            s1, s2 = y1 * z2**3 % P, y2 * z1**3 % P
            h, r = (u2 - u1) % P, (s2 - s1) % P
            v = u1 * h * h % P
            xx = (r * r - 2 * v - h**3) % P
            reference = (xx, (r * (v - xx) - s1 * h**3) % P, z1 * z2 * h % P)
            actual = tuple(output[i] * inverse % P for i in range(3))
            assert actual == reference
            a, b = affine((x1, y1, z1)), affine((x2, y2, z2))
            domain = (not z1 and not z2) or bool(z1 and z2 and (h or r or not y1))
            if not z1:
                host = b
            elif not z2:
                host = a
            elif not h:
                host = None if r else affine_add(a, a)
            else:
                host = affine_add(a, b)
            assert (affine(actual) == host) == bool(domain)
            on_curve = all(
                q is None or (q[1] ** 2 - q[0] ** 3 + 3 * q[0] - 5) % P == 0
                for q in (a, b)
            )
            if on_curve:
                if (
                    a is None
                    and b is None
                    or a is not None
                    and b is not None
                    and (h or r)
                ):
                    assert affine(actual) == affine_add(a, b)
                    valid_group += 1
                    opposite += bool(a is not None and b is not None and not h and r)
                elif a is None or b is None:
                    assert affine(actual) is None and affine_add(a, b) is not None
                    excluded_infinity += 1
                elif a == b and a[1]:
                    assert actual == (0, 0, 0) and affine_add(a, b) is not None
                    excluded_equal += 1
        total_arithmetic += arithmetic
        total_mov += moved + 24
    assert (
        safe_count
        and failures
        and valid_group
        and opposite
        and excluded_equal
        and excluded_infinity
    )
    assert hashes() == before
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        scope=(
            "Pure full-add arithmetic, vector copies and geometry; "
            "no protocol or native ABI claim."
        ),
        sourceSha256=before,
        cases=len(matrix),
        safeFieldCases=safe_count,
        unsafeRawCases=len(matrix) - safe_count,
        validGroupCases=valid_group,
        oppositeCases=opposite,
        coincidentFailureControls=excluded_equal,
        infinityFailureControls=excluded_infinity,
        failedRangeGates=dict(failures),
        sourceSteps=66,
        vectorSteps=12,
        primitiveCallsPerCase=23,
        arithmeticInstructionsPerCase=2481,
        wordTransfersPerCase=196,
        totalArithmeticInstructions=total_arithmetic,
        totalWordTransfers=total_mov,
        inputMatrixSha256=sha256(
            json.dumps(
                [[str(n) for n in p] for p in matrix], separators=(",", ":")
            ).encode()
        ).hexdigest(),
    )
    (ROOT / "docs/benchmarks/p256-point-add-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"PASS {len(matrix)} complete additions, {safe_count} field cases, "
        f"{valid_group} group cases, {total_arithmetic} arithmetic instructions"
    )


if __name__ == "__main__":
    entrypoint(main)
