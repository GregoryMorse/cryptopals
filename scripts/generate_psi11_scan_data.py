"""Propose the published eleven-torsion projective trace-scan arrays.

These are untrusted Python outputs. Lean must separately check their power
ladder provenance, each host Jacobian operation, and the final cross-products.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial
from Python.Set8.schoof import _TorsionComponent


FIELD = 233970423115425145524320034830162017933
A, B = -95051, 11279326


def lean_list(values: tuple[int, ...]) -> str:
    return "[" + ", ".join(map(str, values)) + "]"


def lean_pair(values: tuple[tuple[int, ...], tuple[int, ...]]) -> str:
    return f"⟨{lean_list(values[0])}, {lean_list(values[1])}⟩"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()

    modulus = division_polynomial(11, A, B, FIELD)
    ring = _TorsionComponent(FIELD, A, B, modulus)
    point = (ring.x, ring.y, ring.one)
    first, second = ring.frobenius_points(FIELD)
    seven = ring.scale_point(point, 7)
    target = ring.add_points(second, seven)
    candidate = ring.scale_point(first, 3)
    if not ring.same_point(target, candidate):
        raise ArithmeticError("modulo-11 trace scan does not select residue 3")
    if target[2] == ring.zero or candidate[2] == ring.zero:
        raise ArithmeticError("trace-scan representative is infinite")

    coordinates = {
        "first": first,
        "second": second,
        "seven": seven,
        "target": target,
        "candidate": candidate,
    }
    target_z_squared = ring.mul(target[2], target[2])
    candidate_z_squared = ring.mul(candidate[2], candidate[2])
    target_z_cubed = ring.mul(target[2], target_z_squared)
    candidate_z_cubed = ring.mul(candidate[2], candidate_z_squared)
    cross = {
        "targetZSquared": target_z_squared,
        "candidateZSquared": candidate_z_squared,
        "targetZCubed": target_z_cubed,
        "candidateZCubed": candidate_z_cubed,
        "xLeft": ring.mul(target[0], candidate_z_squared),
        "xRight": ring.mul(candidate[0], target_z_squared),
        "yLeft": ring.mul(target[1], candidate_z_cubed),
        "yRight": ring.mul(candidate[1], target_z_cubed),
    }
    if cross["xLeft"] != cross["xRight"] or cross["yLeft"] != cross["yRight"]:
        raise ArithmeticError("projective trace cross-products disagree")
    lines = [
        "import SchoofTorsionRing",
        "",
        "/-! Untrusted coordinate proposals for the published Ψ₁₁ quotient.",
        "    The intended equation is π²(P) + [7]P = [3]π(P). -/",
        "namespace Cryptopals.SchoofPsi11ScanData",
        "",
        f"def firstXPower : List Int := {lean_list(first[0][0])}",
        f"def firstYMultiplier : List Int := {lean_list(first[1][1])}",
        f"def secondXPower : List Int := {lean_list(second[0][0])}",
        f"def secondYMultiplier : List Int := {lean_list(second[1][1])}",
        "",
    ]
    for name, (x, y, z) in coordinates.items():
        for axis, value in (("X", x), ("Y", y), ("Z", z)):
            lines.append(f"def {name}{axis} : Cryptopals.SchoofTorsionRing.Pair (List Int) := {lean_pair(value)}")
        lines.append("")
    for name, value in cross.items():
        lines.append(f"def {name} : Cryptopals.SchoofTorsionRing.Pair (List Int) := {lean_pair(value)}")
    lines.append("")
    y_left_yy = ring.polys.mul(target[1][1], candidate_z_cubed[1])
    lines.append(f"def yLeftYY : List Int := {lean_list(y_left_yy)}")
    lines.append("")
    lines.append("end Cryptopals.SchoofPsi11ScanData")
    lines.append("")
    content = "\n".join(lines)
    output = ROOT / "lean" / "SchoofPsi11ScanData.lean"
    if args.check_lean:
        if output.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {output}")
    elif not output.exists() or output.read_text(encoding="utf-8") != content:
        output.write_text(content, encoding="utf-8")
    print(output)

    two = ring.double(point)
    three = ring.add_points(point, two)
    four = ring.double(two)
    first_double = ring.double(first)
    if ring.add_points(three, four) != seven:
        raise ArithmeticError("seven-point source path differs from scan")
    if ring.add_points(first, first_double) != candidate:
        raise ArithmeticError("candidate source path differs from scan")
    source_lines = [
        "import SchoofTorsionRing",
        "",
        "/-! Untrusted intermediate Jacobian coordinates for the Ψ₁₁ scan. -/",
        "namespace Cryptopals.SchoofPsi11SourceData",
        "",
    ]
    for name, (x, y, z) in {
        "two": two,
        "three": three,
        "four": four,
        "firstDouble": first_double,
    }.items():
        for axis, value in (("X", x), ("Y", y), ("Z", z)):
            source_lines.append(
                f"def {name}{axis} : Cryptopals.SchoofTorsionRing.Pair (List Int) := "
                f"{lean_pair(value)}"
            )
        source_lines.append("")
    def double_trace(seed):
        xx = ring.mul(seed[0], seed[0])
        yy = ring.mul(seed[1], seed[1])
        yyyy = ring.mul(yy, yy)
        s = ring.scale(ring.mul(seed[0], yy), 4)
        z2 = ring.mul(seed[2], seed[2])
        m = ring.add(ring.scale(xx, 3), ring.mul(ring.a, ring.mul(z2, z2)))
        mm = ring.mul(m, m)
        two_s = ring.scale(s, 2)
        x3 = ring.sub(mm, two_s)
        sx3 = ring.sub(s, x3)
        mx = ring.mul(m, sx3)
        eight_yyyy = ring.scale(yyyy, 8)
        y3 = ring.sub(mx, eight_yyyy)
        z3 = ring.scale(ring.mul(seed[1], seed[2]), 2)
        return (x3, y3, z3), {
            "XX": xx, "YY": yy, "YYYY": yyyy, "S": s,
            "Z2": z2, "M": m, "MM": mm, "TwoS": two_s,
            "SX3": sx3, "MX": mx, "EightYYYY": eight_yyyy,
        }

    for label, seed, expected in (
        ("first", first, first_double),
        ("two", two, four),
    ):
        rebuilt, trace = double_trace(seed)
        if rebuilt != expected:
            raise ArithmeticError(f"{label} doubling intermediates disagree")
        for name, value in trace.items():
            source_lines.append(
                f"def {label}{name} : Cryptopals.SchoofTorsionRing.Pair "
                f"(List Int) := {lean_pair(value)}"
            )
        if label == "two":
            for axis, value in zip("XYZ", rebuilt):
                source_lines.append(
                    f"def twoDouble{axis} : Cryptopals.SchoofTorsionRing.Pair "
                    f"(List Int) := {lean_pair(value)}"
                )
    def add_trace(left, right):
        z1_sq = ring.mul(left[2], left[2])
        z2_sq = ring.mul(right[2], right[2])
        z1_cube = ring.mul(left[2], z1_sq)
        z2_cube = ring.mul(right[2], z2_sq)
        u1 = ring.mul(left[0], z2_sq)
        u2 = ring.mul(right[0], z1_sq)
        s1 = ring.mul(left[1], z2_cube)
        s2 = ring.mul(right[1], z1_cube)
        h = ring.sub(u2, u1)
        r = ring.sub(s2, s1)
        if h == ring.zero:
            raise ArithmeticError("source addition is not on the distinct branch")
        h2 = ring.mul(h, h)
        h3 = ring.mul(h, h2)
        u1h2 = ring.mul(u1, h2)
        rr = ring.mul(r, r)
        rr_minus_h3 = ring.sub(rr, h3)
        two_u1h2 = ring.scale(u1h2, 2)
        x3 = ring.sub(rr_minus_h3, two_u1h2)
        u1h2_minus_x3 = ring.sub(u1h2, x3)
        r_times = ring.mul(r, u1h2_minus_x3)
        s1h3 = ring.mul(s1, h3)
        y3 = ring.sub(r_times, s1h3)
        hz1 = ring.mul(h, left[2])
        z3 = ring.mul(hz1, right[2])
        trace = {
            "Z1Sq": z1_sq, "Z2Sq": z2_sq,
            "Z1Cube": z1_cube, "Z2Cube": z2_cube,
            "U1": u1, "U2": u2, "S1": s1, "S2": s2,
            "H": h, "R": r, "H2": h2, "H3": h3,
            "U1H2": u1h2, "RR": rr,
            "RRMinusH3": rr_minus_h3, "TwoU1H2": two_u1h2,
            "X3": x3, "U1H2MinusX3": u1h2_minus_x3,
            "RTimes": r_times, "S1H3": s1h3, "Y3": y3,
            "HZ1": hz1, "Z3": z3,
        }
        return (x3, y3, z3), trace

    separate_traces = {}
    for label, left, right, expected in (
        ("candidate", first, first_double, candidate),
        ("three", point, two, three),
        ("seven", three, four, seven),
        ("target", second, seven, target),
    ):
        rebuilt, trace = add_trace(left, right)
        if rebuilt != expected:
            raise ArithmeticError(f"{label} addition trace differs from scan")
        trace_lines = []
        for name, value in trace.items():
            trace_lines.append(
                f"def {label}{name} : Cryptopals.SchoofTorsionRing.Pair "
                f"(List Int) := {lean_pair(value)}"
            )
        if label == "candidate":
            source_lines.extend(trace_lines)
        else:
            separate_traces[label] = trace_lines
    source_lines.extend(["end Cryptopals.SchoofPsi11SourceData", ""])
    source_content = "\n".join(source_lines)
    source_output = ROOT / "lean" / "SchoofPsi11SourceData.lean"
    if args.check_lean:
        if source_output.read_text(encoding="utf-8") != source_content:
            raise SystemExit(f"Generated Lean source differs: {source_output}")
    elif (not source_output.exists() or
          source_output.read_text(encoding="utf-8") != source_content):
        source_output.write_text(source_content, encoding="utf-8")
    print(source_output)

    for label, trace_lines in separate_traces.items():
        module = f"SchoofPsi11Source{label.title()}Data"
        data = "\n".join([
            "import SchoofTorsionRing", "",
            f"/-! Untrusted {label} Jacobian addition intermediates. -/",
            f"namespace Cryptopals.{module}", "",
            *trace_lines, "",
            f"end Cryptopals.{module}", "",
        ])
        path = ROOT / "lean" / f"{module}.lean"
        if args.check_lean:
            if path.read_text(encoding="utf-8") != data:
                raise SystemExit(f"Generated Lean source differs: {path}")
        elif not path.exists() or path.read_text(encoding="utf-8") != data:
            path.write_text(data, encoding="utf-8")
        print(path)


if __name__ == "__main__":
    main()
