"""Propose quotient inverses for finite Psi-17 projective source points.

Every proposed inverse is checked with the manual Lean quadratic-ring product.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial, gcd  # noqa: E402
from Python.Set8.schoof import (  # noqa: E402
    _TorsionComponent, _TorsionRing, _polynomial_inverse_mod,
)
from generate_psi17_scan import lean_pair  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933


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
    first, second = ring.frobenius_points(FIELD)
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
    total = a(second, ten)
    S = "Cryptopals.SchoofPsi17ScalarData"
    R = "Cryptopals.SchoofPsi17ScanData"
    points = {
        "Two": (two[2], f"{S}.two.z"),
        "Four": (four[2], f"{S}.four.z"),
        "Eight": (eight[2], f"{S}.eight.z"),
        "Ten": (ten[2], f"{S}.ten.z"),
        "FirstTwo": (first_two[2], f"{S}.firstTwo.z"),
        "FirstFour": (first_four[2], f"{S}.firstFour.z"),
        "FirstEight": (first_eight[2], f"{S}.firstEight.z"),
        "FirstFive": (first_five[2], f"{S}.firstFive.z"),
        "FirstThirteen": (first_thirteen[2], f"{R}.thirteenZ"),
        "Total": (total[2], f"{R}.totalZ"),
    }
    modules = []
    for name, (value, expression) in points.items():
        norm = ring._norm(value)
        if gcd(norm, ring.polys.modulus, FIELD) != (1,):
            raise ArithmeticError(f"{name} Z has nonunit norm")
        norm_inverse = _polynomial_inverse_mod(norm, ring.polys.modulus, FIELD)
        conjugate = (value[0], ring.polys.neg(value[1]))
        inverse = ring.mul(conjugate, (norm_inverse, ()))
        if ring.mul(value, inverse) != ring.one:
            raise ArithmeticError(f"{name} proposed inverse failed")
        module = f"SchoofPsi17{name}ZUnit"
        content = f"""import SchoofPsi17ScalarData
import SchoofPsi17ScanData
import SchoofPsi17FastPair

/-! Checked inverse of the {name} projective Z coordinate. -/
namespace Cryptopals.{module}
set_option maxRecDepth 32768
set_option maxHeartbeats 0

def value : Cryptopals.SchoofTorsionRing.Pair (List Int) := {expression}
def inverse : Cryptopals.SchoofTorsionRing.Pair (List Int) :=
  {lean_pair(inverse)}

theorem checked : Cryptopals.SchoofPsi17FastPair.pairMul value inverse =
    ⟨[1], []⟩ := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.{module}
"""
        put(LEAN / f"{module}.lean", content, args.check_lean)
        modules.append(module)
    lakefile = LEAN / "lakefile.toml"
    content = lakefile.read_text(encoding="utf-8")
    for module in modules:
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {module}")
            content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(content, encoding="utf-8")
    print(f"Generated {len(points)} Psi-17 Z-inverse certificates")


if __name__ == "__main__":
    main()
