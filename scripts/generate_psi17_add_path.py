"""Certify one Psi-17 Jacobian addition through primitive source operations."""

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
S = "Cryptopals.SchoofPsi17ScalarData"


def put(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("Ten", "FirstFive", "FirstThirteen", "Total"))
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    ring = _TorsionComponent(
        FIELD, -95051, 11279326,
        division_polynomial(17, -95051, 11279326, FIELD),
    )
    origin = (ring.x, ring.y, ring.one)
    first, second = ring.frobenius_points(FIELD)
    d = lambda point: _TorsionRing.double(ring, point)
    a = lambda left, right: _TorsionRing.add_points(ring, left, right)
    two, four = d(origin), d(d(origin))
    eight = d(four)
    ten = a(two, eight)
    first_four = d(d(first))
    first_eight = d(first_four)
    first_five = a(first, first_four)
    first_thirteen = a(first_five, first_eight)
    cases = {
        "Ten": (two, eight, ten, f"{S}.two", f"{S}.eight", f"{S}.ten"),
        "FirstFive": (first, first_four, first_five,
                      f"{J}.first", f"{S}.firstFour", f"{S}.firstFive"),
        "FirstThirteen": (first_five, first_eight, first_thirteen,
                          f"{S}.firstFive", f"{S}.firstEight",
                          f"{S}.firstThirteen"),
        "Total": (second, ten, a(second, ten),
                  f"{J}.second", f"{S}.ten", f"{J}.total"),
    }
    left, right, target, left_expr, right_expr, target_expr = cases[args.kind]
    prefix = f"SchoofPsi17{args.kind}Add"
    D = f"Cryptopals.{prefix}Data"
    values = {}
    checks = []

    def mul(name, x, y, lhs, rhs):
        value = ring.mul(lhs, rhs)
        values[name] = value
        checks.append((name, f"{J}.pairMul {x} {y}"))
        return value

    def sub(name, x, y, lhs, rhs):
        value = ring.sub(lhs, rhs)
        values[name] = value
        checks.append((name, f"{J}.pairSub {x} {y}"))
        return value

    def scale(name, scalar, x, value):
        result = ring.scale(value, scalar)
        values[name] = result
        checks.append((name, f"{J}.pairScale {scalar} {x}"))
        return result

    z1sq = mul("z1sq", f"{left_expr}.z", f"{left_expr}.z", left[2], left[2])
    z2sq = mul("z2sq", f"{right_expr}.z", f"{right_expr}.z", right[2], right[2])
    z1cube = mul("z1cube", f"{left_expr}.z", f"{D}.z1sq", left[2], z1sq)
    z2cube = mul("z2cube", f"{right_expr}.z", f"{D}.z2sq", right[2], z2sq)
    u1 = mul("u1", f"{left_expr}.x", f"{D}.z2sq", left[0], z2sq)
    u2 = mul("u2", f"{right_expr}.x", f"{D}.z1sq", right[0], z1sq)
    s1 = mul("s1", f"{left_expr}.y", f"{D}.z2cube", left[1], z2cube)
    s2 = mul("s2", f"{right_expr}.y", f"{D}.z1cube", right[1], z1cube)
    h = sub("h", f"{D}.u2", f"{D}.u1", u2, u1)
    r = sub("r", f"{D}.s2", f"{D}.s1", s2, s1)
    h2 = mul("h2", f"{D}.h", f"{D}.h", h, h)
    h3 = mul("h3", f"{D}.h", f"{D}.h2", h, h2)
    u1h2 = mul("u1h2", f"{D}.u1", f"{D}.h2", u1, h2)
    rr = mul("rr", f"{D}.r", f"{D}.r", r, r)
    rr_h3 = sub("rrH3", f"{D}.rr", f"{D}.h3", rr, h3)
    two_u1h2 = scale("twoU1H2", 2, f"{D}.u1h2", u1h2)
    x3 = sub("x3", f"{D}.rrH3", f"{D}.twoU1H2", rr_h3, two_u1h2)
    u1h2_x3 = sub("u1h2X3", f"{D}.u1h2", f"{D}.x3", u1h2, x3)
    rtimes = mul("rtimes", f"{D}.r", f"{D}.u1h2X3", r, u1h2_x3)
    s1h3 = mul("s1h3", f"{D}.s1", f"{D}.h3", s1, h3)
    y3 = sub("y3", f"{D}.rtimes", f"{D}.s1h3", rtimes, s1h3)
    hz1 = mul("hz1", f"{D}.h", f"{left_expr}.z", h, left[2])
    z3 = mul("z3", f"{D}.hz1", f"{right_expr}.z", hz1, right[2])
    if (x3, y3, z3) != target:
        raise ArithmeticError(f"{args.kind} source addition disagrees")
    data = (
        "import SchoofPsi17ScalarData\n\n"
        f"/-! Proposed intermediates for {args.kind} Psi-17 addition. -/\n"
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
    imports = "".join(f"import {prefix}Step{i}\n" for i in range(len(checks)))
    rewrites = ",\n    ".join(
        f"Cryptopals.{prefix}Step{i}.checked" for i in range(len(checks)))
    final = f"""{imports}
/-! The checked primitive operations compose to the proposed point. -/
namespace Cryptopals.{prefix}Final

open Cryptopals.SchoofPsi17JacobianSource
open {D}

theorem checked : sourceAddDistinct {left_expr} {right_expr} =
    {target_expr} := by
  simp only [sourceAddDistinct, Id.run]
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
    print(f"Generated {len(checks)} primitive {args.kind} addition checks")


if __name__ == "__main__":
    main()
