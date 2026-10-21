"""Propose the published seven-torsion trace-scan coordinate certificate.

This producer uses the manual Python Schoof ring. Its output is untrusted:
Lean checks the coordinate cross-products and the geometric bridge connects
the projective coordinates to actual curve-group points.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial, gcd
from Python.Set8.schoof import _TorsionComponent


FIELD = 233970423115425145524320034830162017933
A, B = -95051, 11279326


def lean_list(values: tuple[int, ...]) -> str:
    return "[" + ", ".join(str(value) for value in values) + "]"


def lean_pair(value: tuple[tuple[int, ...], tuple[int, ...]]) -> str:
    return f"⟨{lean_list(value[0])}, {lean_list(value[1])}⟩"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()

    modulus = division_polynomial(7, A, B, FIELD)
    ring = _TorsionComponent(FIELD, A, B, modulus)
    point = (ring.x, ring.y, ring.one)
    first, second = ring.frobenius_points(FIELD)
    target = ring.add_points(second, point)
    candidate = ring.scale_point(first, 4)
    doubled = ring.double(first)
    if gcd(modulus, ring._norm(first[1]), FIELD) != (1,):
        raise ArithmeticError("first doubling has an exceptional seventh root")
    xx = ring.mul(first[0], first[0])
    yy = ring.mul(first[1], first[1])
    yyyy = ring.mul(yy, yy)
    s = ring.scale(ring.mul(first[0], yy), 4)
    z2 = ring.mul(first[2], first[2])
    m = ring.add(ring.scale(xx, 3), ring.mul(ring.a, ring.mul(z2, z2)))
    mm = ring.mul(m, m)
    two_s = ring.scale(s, 2)
    x3 = ring.sub(mm, two_s)
    sx3 = ring.sub(s, x3)
    mx = ring.mul(m, sx3)
    eight_yyyy = ring.scale(yyyy, 8)
    assert x3 == doubled[0]
    assert ring.sub(mx, eight_yyyy) == doubled[1]
    fourfold = ring.double(doubled)
    fxx = ring.mul(doubled[0], doubled[0])
    fyy = ring.mul(doubled[1], doubled[1])
    fyyyy = ring.mul(fyy, fyy)
    fs = ring.scale(ring.mul(doubled[0], fyy), 4)
    fz2 = ring.mul(doubled[2], doubled[2])
    fm = ring.add(ring.scale(fxx, 3), ring.mul(ring.a, ring.mul(fz2, fz2)))
    fmm = ring.mul(fm, fm)
    ftwo_s = ring.scale(fs, 2)
    fx3 = ring.sub(fmm, ftwo_s)
    fsx3 = ring.sub(fs, fx3)
    fmx = ring.mul(fm, fsx3)
    feight_yyyy = ring.scale(fyyyy, 8)
    assert fx3 == fourfold[0]
    assert ring.sub(fmx, feight_yyyy) == fourfold[1]
    assert fourfold == candidate
    az1sq = ring.mul(second[2], second[2])
    az2sq = ring.mul(point[2], point[2])
    au1 = ring.mul(second[0], az2sq)
    au2 = ring.mul(point[0], az1sq)
    as1 = ring.mul(second[1], ring.mul(point[2], az2sq))
    as2 = ring.mul(point[1], ring.mul(second[2], az1sq))
    ah = ring.sub(au2, au1)
    ar = ring.sub(as2, as1)
    if ah == ring.zero:
        raise ArithmeticError("source addition takes an exceptional branch")
    if ah[1] or gcd(modulus, ah[0], FIELD) != (1,):
        raise ArithmeticError("source addition has an exceptional seventh root")
    if gcd(modulus, ring._norm(doubled[1]), FIELD) != (1,):
        raise ArithmeticError("second doubling has an exceptional seventh root")
    ah2 = ring.mul(ah, ah)
    ah3 = ring.mul(ah, ah2)
    au1h2 = ring.mul(au1, ah2)
    arr = ring.mul(ar, ar)
    arr_h3 = ring.sub(arr, ah3)
    atwo_u1h2 = ring.scale(au1h2, 2)
    ax3 = ring.sub(arr_h3, atwo_u1h2)
    au1h2_x3 = ring.sub(au1h2, ax3)
    ary = ring.mul(ar, au1h2_x3)
    as1h3 = ring.mul(as1, ah3)
    assert ax3 == target[0]
    assert ring.sub(ary, as1h3) == target[1]
    if tuple(ring.double(doubled)) != candidate:
        raise ArithmeticError("fourfold source point differs from two doubles")
    if not ring.same_point(target, candidate):
        raise ArithmeticError("published seven-torsion trace scan is not four")

    z_target_squared = ring.mul(target[2], target[2])
    z_candidate_squared = ring.mul(candidate[2], candidate[2])
    x_left = ring.mul(target[0], z_candidate_squared)
    x_right = ring.mul(candidate[0], z_target_squared)
    z_target_cubed = ring.mul(target[2], z_target_squared)
    z_candidate_cubed = ring.mul(candidate[2], z_candidate_squared)
    y_left = ring.mul(target[1], z_candidate_cubed)
    y_right = ring.mul(candidate[1], z_target_cubed)
    x_difference = ring.sub(
        x_left, x_right,
    )
    y_difference = ring.sub(y_left, y_right)
    assert x_difference == ring.zero
    assert y_difference == ring.zero

    definitions = [
        ("firstX", first[0][0]),
        ("firstYRatio", first[1][1]),
        ("secondX", second[0][0]),
        ("secondYRatio", second[1][1]),
    ]
    coordinates = [
        ("targetX", target[0]),
        ("targetY", target[1]),
        ("targetZ", target[2]),
        ("candidateX", candidate[0]),
        ("candidateY", candidate[1]),
        ("candidateZ", candidate[2]),
        ("doubleX", doubled[0]),
        ("doubleY", doubled[1]),
        ("doubleZ", doubled[2]),
        ("doubleXX", xx),
        ("doubleYY", yy),
        ("doubleYYYY", yyyy),
        ("doubleS", s),
        ("doubleZ2", z2),
        ("doubleM", m),
        ("doubleMM", mm),
        ("doubleTwoS", two_s),
        ("doubleSX3", sx3),
        ("doubleMX", mx),
        ("doubleEightYYYY", eight_yyyy),
        ("fourfoldXX", fxx),
        ("fourfoldYY", fyy),
        ("fourfoldYYYY", fyyyy),
        ("fourfoldS", fs),
        ("fourfoldZ2", fz2),
        ("fourfoldM", fm),
        ("fourfoldMM", fmm),
        ("fourfoldTwoS", ftwo_s),
        ("fourfoldSX3", fsx3),
        ("fourfoldMX", fmx),
        ("fourfoldEightYYYY", feight_yyyy),
        ("addZ1Sq", az1sq),
        ("addZ2Sq", az2sq),
        ("addU1", au1),
        ("addU2", au2),
        ("addS1", as1),
        ("addS2", as2),
        ("addH", ah),
        ("addR", ar),
        ("addH2", ah2),
        ("addH3", ah3),
        ("addU1H2", au1h2),
        ("addRR", arr),
        ("addRRH3", arr_h3),
        ("addTwoU1H2", atwo_u1h2),
        ("addU1H2X3", au1h2_x3),
        ("addRY", ary),
        ("addS1H3", as1h3),
        ("targetZSquared", z_target_squared),
        ("candidateZSquared", z_candidate_squared),
        ("targetZCubed", z_target_cubed),
        ("candidateZCubed", z_candidate_cubed),
        ("xLeft", x_left),
        ("xRight", x_right),
        ("yLeft", y_left),
        ("yRight", y_right),
    ]
    lines = [
        "import SchoofPsi7PowerBridge",
        "",
        "/-! Untrusted concrete projective trace-scan coordinates over the",
        "    published curve's seventh-division quotient ring. -/",
        "namespace Cryptopals.SchoofPsi7ScanData",
        "",
    ]
    for name, values in definitions:
        lines.extend([f"def {name} : List ℤ := {lean_list(values)}", ""])
    for name, value in coordinates:
        lines.extend([
            f"def {name} : Cryptopals.SchoofTorsionRing.Pair (List ℤ) :=",
            f"  {lean_pair(value)}",
            "",
        ])
    lines.extend(["end Cryptopals.SchoofPsi7ScanData", ""])
    output = ROOT / "lean" / "SchoofPsi7ScanData.lean"
    content = "\n".join(lines)
    if args.check_lean:
        if output.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {output}")
    else:
        output.write_text(content, encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
