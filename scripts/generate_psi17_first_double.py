"""Split [2]pi(P) into kernel-checkable Psi-17 Jacobian operations."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial  # noqa: E402
from Python.Set8.schoof import _TorsionComponent, _TorsionRing  # noqa: E402
from generate_psi17_scan import lean_pair  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
J = "Cryptopals.SchoofPsi17JacobianSource"


def put(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=("First", "FirstTwo", "FirstFour", "Four"),
                        default="First")
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    ring = _TorsionComponent(
        FIELD, -95051, 11279326,
        division_polynomial(17, -95051, 11279326, FIELD),
    )
    first, _ = ring.frobenius_points(FIELD)
    origin = (ring.x, ring.y, ring.one)
    two = _TorsionRing.double(ring, origin)
    four = _TorsionRing.double(ring, two)
    first_two = _TorsionRing.double(ring, first)
    first_four = _TorsionRing.double(ring, first_two)
    point, input_expr, output_expr = {
        "First": (first, f"{J}.first", "Cryptopals.SchoofPsi17ScalarData.firstTwo"),
        "FirstTwo": (first_two, "Cryptopals.SchoofPsi17ScalarData.firstTwo",
                     "Cryptopals.SchoofPsi17ScalarData.firstFour"),
        "FirstFour": (first_four, "Cryptopals.SchoofPsi17ScalarData.firstFour",
                      "Cryptopals.SchoofPsi17ScalarData.firstEight"),
        "Four": (four, "Cryptopals.SchoofPsi17ScalarData.four",
                 "Cryptopals.SchoofPsi17ScalarData.eight"),
    }[args.kind]
    prefix = f"SchoofPsi17{args.kind}Double"
    D = f"Cryptopals.{prefix}Data"
    a = ring.a
    values = {}
    checks = []

    def mul(name, left, right, lhs, rhs):
        value = ring.mul(lhs, rhs)
        values[name] = value
        checks.append((name, f"{J}.pairMul {left} {right}"))
        return value

    def add(name, left, right, lhs, rhs):
        value = ring.add(lhs, rhs)
        values[name] = value
        checks.append((name, f"{J}.pairAdd {left} {right}"))
        return value

    def sub(name, left, right, lhs, rhs):
        value = ring.sub(lhs, rhs)
        values[name] = value
        checks.append((name, f"{J}.pairSub {left} {right}"))
        return value

    def scale(name, scalar, source, value):
        result = ring.scale(value, scalar)
        values[name] = result
        checks.append((name, f"{J}.pairScale {scalar} {source}"))
        return result

    xx = mul("xx", f"{input_expr}.x", f"{input_expr}.x", point[0], point[0])
    yy = mul("yy", f"{input_expr}.y", f"{input_expr}.y", point[1], point[1])
    yyyy = mul("yyyy", f"{D}.yy", f"{D}.yy", yy, yy)
    xyy = mul("xyy", f"{input_expr}.x", f"{D}.yy", point[0], yy)
    s = scale("s", 4, f"{D}.xyy", xyy)
    z2 = mul("z2", f"{input_expr}.z", f"{input_expr}.z", point[2], point[2])
    z4 = mul("z4", f"{D}.z2", f"{D}.z2", z2, z2)
    az4 = mul("az4", f"{J}.curveA", f"{D}.z4", a, z4)
    three_xx = scale("threeXX", 3, f"{D}.xx", xx)
    m = add("m", f"{D}.threeXX", f"{D}.az4", three_xx, az4)
    mm = mul("mm", f"{D}.m", f"{D}.m", m, m)
    two_s = scale("twoS", 2, f"{D}.s", s)
    x3 = sub("x3", f"{D}.mm", f"{D}.twoS", mm, two_s)
    sx3 = sub("sx3", f"{D}.s", f"{D}.x3", s, x3)
    mx = mul("mx", f"{D}.m", f"{D}.sx3", m, sx3)
    eight_yyyy = scale("eightYYYY", 8, f"{D}.yyyy", yyyy)
    y3 = sub("y3", f"{D}.mx", f"{D}.eightYYYY", mx, eight_yyyy)
    yz = mul("yz", f"{input_expr}.y", f"{input_expr}.z", point[1], point[2])
    z3 = scale("z3", 2, f"{D}.yz", yz)
    if (x3, y3, z3) != _TorsionRing.double(ring, point):
        raise ArithmeticError(f"{args.kind} source doubling path disagrees")

    data = (
        "import SchoofPsi17ScalarData\n\n"
        f"/-! Proposed intermediates for {args.kind} Psi-17 doubling. -/\n"
        f"namespace {D}\n\n"
        + "\n".join(f"def {name} : Cryptopals.SchoofTorsionRing.Pair (List Int) := "
                    f"{lean_pair(value)}" for name, value in values.items())
        + f"\n\nend {D}\n"
    )
    put(LEAN / f"{prefix}Data.lean", data, args.check_lean)
    for index, (name, operation) in enumerate(checks):
        module = f"{prefix}Step{index}"
        content = f"""import {prefix}Data

namespace Cryptopals.{module}
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : {operation} = {D}.{name} := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.{module}
"""
        put(LEAN / f"{module}.lean", content, args.check_lean)
    imports = "".join(f"import {prefix}Step{i}\n"
                      for i in range(len(checks)))
    rewrites = ",\n    ".join(
        f"Cryptopals.{prefix}Step{i}.checked"
        for i in range(len(checks))
    )
    final = f"""{imports}
/-! Every primitive source operation is checked before composition. -/
namespace Cryptopals.{prefix}Final

open Cryptopals.SchoofPsi17JacobianSource
open {D}

theorem checked : sourceDouble curveA {input_expr} =
    {output_expr} := by
  simp only [sourceDouble, Id.run]
  rw [{rewrites}]
  rfl

end Cryptopals.{prefix}Final
"""
    put(LEAN / f"{prefix}Final.lean", final, args.check_lean)
    lakefile = LEAN / "lakefile.toml"
    content = lakefile.read_text(encoding="utf-8")
    for module in [f"{prefix}Data",
                   *[f"{prefix}Step{i}" for i in range(len(checks))],
                   f"{prefix}Final"]:
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {module}")
            content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(content, encoding="utf-8")
    print(f"Generated {len(checks)} primitive {args.kind} doubling checks")


if __name__ == "__main__":
    main()
