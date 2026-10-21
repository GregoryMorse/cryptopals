"""Propose source-shaped small-scalar paths for the Psi-17 trace scan.

The generated Lean equalities check each point operation independently.
Python coordinates are never accepted as axioms.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial, gcd  # noqa: E402
from Python.Set8.schoof import _TorsionComponent, _TorsionRing  # noqa: E402
from generate_psi17_scan import lean_pair  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi17Scalar"
NAMESPACE = f"Cryptopals.{PREFIX}Data"
J = "Cryptopals.SchoofPsi17JacobianSource"


def lean_point(point: tuple) -> str:
    return "⟨" + ", ".join(lean_pair(value) for value in point) + "⟩"


def put(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    ring = _TorsionComponent(
        FIELD, -95051, 11279326,
        division_polynomial(17, -95051, 11279326, FIELD),
    )
    origin = (ring.x, ring.y, ring.one)
    first, _ = ring.frobenius_points(FIELD)
    d = lambda point: _TorsionRing.double(ring, point)
    a = lambda left, right: _TorsionRing.add_points(ring, left, right)

    two = d(origin)
    four = d(two)
    eight = d(four)
    ten = a(two, eight)
    first_two = d(first)
    first_four = d(first_two)
    first_eight = d(first_four)
    first_five = a(first, first_four)
    first_thirteen = a(first_five, first_eight)
    points = {
        "two": two, "four": four, "eight": eight, "ten": ten,
        "firstTwo": first_two, "firstFour": first_four,
        "firstEight": first_eight, "firstFive": first_five,
        "firstThirteen": first_thirteen,
    }
    if ten != _TorsionRing.scale_point(ring, origin, 10):
        raise ArithmeticError("10P path disagrees with binary scalar")
    if first_thirteen != _TorsionRing.scale_point(ring, first, 13):
        raise ArithmeticError("13pi(P) path disagrees with binary scalar")
    for name, point in points.items():
        if gcd(ring._norm(point[2]), ring.polys.modulus, FIELD) != (1,):
            raise ArithmeticError(f"{name} has a nonunit Z")
    operations = {
        "Two": f"{J}.sourceDouble {J}.curveA {J}.origin",
        "Four": f"{J}.sourceDouble {J}.curveA {NAMESPACE}.two",
        "Eight": f"{J}.sourceDouble {J}.curveA {NAMESPACE}.four",
        "Ten": f"{J}.sourceAddDistinct {NAMESPACE}.two {NAMESPACE}.eight",
        "FirstTwo": f"{J}.sourceDouble {J}.curveA {J}.first",
        "FirstFour": f"{J}.sourceDouble {J}.curveA {NAMESPACE}.firstTwo",
        "FirstEight": f"{J}.sourceDouble {J}.curveA {NAMESPACE}.firstFour",
        "FirstFive": f"{J}.sourceAddDistinct {J}.first {NAMESPACE}.firstFour",
        "FirstThirteen": f"{J}.sourceAddDistinct {NAMESPACE}.firstFive {NAMESPACE}.firstEight",
    }
    data = (
        "import SchoofPsi17JacobianSource\n\n"
        "/-! Untrusted source coordinates for [10]P and [13]pi(P). -/\n"
        f"namespace {NAMESPACE}\n\n"
        + "\n\n".join(
            f"def {name} : {J}.SourcePoint := {lean_point(point)}"
            for name, point in points.items()
        )
        + f"\n\nend {NAMESPACE}\n"
    )
    put(LEAN / f"{PREFIX}Data.lean", data, args.check_lean)
    for name, operation in operations.items():
        module = f"{PREFIX}{name}"
        value = name[0].lower() + name[1:]
        double_path = {
            "FirstTwo": "First",
            "FirstFour": "FirstTwo",
            "FirstEight": "FirstFour",
            "Eight": "Four",
        }.get(name)
        if double_path is not None:
            content = f"""import SchoofPsi17{double_path}DoubleFinal

namespace Cryptopals.{module}

theorem checked : {operation} = {NAMESPACE}.{value} :=
  Cryptopals.SchoofPsi17{double_path}DoubleFinal.checked

end Cryptopals.{module}
"""
        elif name in ("Ten", "FirstFive", "FirstThirteen"):
            content = f"""import SchoofPsi17{name}AddFinal

namespace Cryptopals.{module}

theorem checked : {operation} = {NAMESPACE}.{value} :=
  Cryptopals.SchoofPsi17{name}AddFinal.checked

end Cryptopals.{module}
"""
        else:
            content = f"""import {PREFIX}Data

/-! A kernel-checked Psi-17 source scalar operation. -/
namespace Cryptopals.{module}
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : {operation} = {NAMESPACE}.{value} := by
  apply Cryptopals.SchoofProjective.Point.ext <;>
    apply Cryptopals.SchoofTorsionRing.Pair.ext <;>
    decide +kernel

end Cryptopals.{module}
"""
        put(LEAN / f"{module}.lean", content, args.check_lean)
    lakefile = LEAN / "lakefile.toml"
    content = lakefile.read_text(encoding="utf-8")
    for module in [f"{PREFIX}Data", *[f"{PREFIX}{name}" for name in operations]]:
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {module}")
            content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(content, encoding="utf-8")
    print("Generated nine Psi-17 scalar-path proof obligations")


if __name__ == "__main__":
    main()
