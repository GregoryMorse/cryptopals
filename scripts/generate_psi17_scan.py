"""Propose a full-ring Psi-17 projective trace scan for Lean checking.

Python supplies arrays only. The generated cross-product claims are checked
by Lean's kernel through the manual quadratic quotient arithmetic.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial, gcd  # noqa: E402
from Python.Set8.schoof import _TorsionComponent, _TorsionRing  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933


def lean_list(value: tuple[int, ...]) -> str:
    return "[" + ", ".join(map(str, value)) + "]"


def lean_pair(value: tuple[tuple[int, ...], tuple[int, ...]]) -> str:
    return f"⟨{lean_list(value[0])}, {lean_list(value[1])}⟩"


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
    ten = _TorsionRing.scale_point(ring, origin, 10)
    thirteen = _TorsionRing.scale_point(ring, first, 13)
    total = _TorsionRing.add_points(ring, second, ten)
    if not _TorsionRing.same_point(ring, total, thirteen):
        raise ArithmeticError("full Psi-17 projective trace-13 scan failed")
    for point in (ten, thirteen, total):
        if gcd(ring._norm(point[2]), ring.polys.modulus, FIELD) != (1,):
            raise ArithmeticError("trace scan encountered a nonunit Z")

    pairs = {"origin": origin, "first": first, "second": second,
             "ten": ten, "thirteen": thirteen, "total": total}
    z_total_sq = ring.mul(total[2], total[2])
    z_thirteen_sq = ring.mul(thirteen[2], thirteen[2])
    z_total_cube = ring.mul(z_total_sq, total[2])
    z_thirteen_cube = ring.mul(z_thirteen_sq, thirteen[2])
    values = {
        "totalZSquared": z_total_sq,
        "thirteenZSquared": z_thirteen_sq,
        "totalZCubed": z_total_cube,
        "thirteenZCubed": z_thirteen_cube,
        "xLeft": ring.mul(total[0], z_thirteen_sq),
        "xRight": ring.mul(thirteen[0], z_total_sq),
        "yLeft": ring.mul(total[1], z_thirteen_cube),
        "yRight": ring.mul(thirteen[1], z_total_cube),
    }
    if values["xLeft"] != values["xRight"] or values["yLeft"] != values["yRight"]:
        raise ArithmeticError("projective cross-products disagree")
    namespace = "Cryptopals.SchoofPsi17ScanData"
    lines = [
        "import SchoofTorsionRing", "",
        "/-! Proposed Psi-17 trace-13 arrays; the proofs live in separate modules. -/",
        f"namespace {namespace}", "",
    ]
    for name, point in pairs.items():
        for axis, value in zip("XYZ", point):
            lines.append(
                f"def {name}{axis} : Cryptopals.SchoofTorsionRing.Pair "
                f"(List Int) := {lean_pair(value)}"
            )
        lines.append("")
    for name, value in values.items():
        lines.append(
            f"def {name} : Cryptopals.SchoofTorsionRing.Pair "
            f"(List Int) := {lean_pair(value)}"
        )
    lines.extend(["", f"end {namespace}", ""])
    put(LEAN / "SchoofPsi17ScanData.lean", "\n".join(lines), args.check_lean)

    checks = [
        ("total_z_squared", "pairMul totalZ totalZ = totalZSquared"),
        ("thirteen_z_squared", "pairMul thirteenZ thirteenZ = thirteenZSquared"),
        ("total_z_cubed", "pairMul totalZSquared totalZ = totalZCubed"),
        ("thirteen_z_cubed", "pairMul thirteenZSquared thirteenZ = thirteenZCubed"),
        ("x_left", "pairMul totalX thirteenZSquared = xLeft"),
        ("x_right", "pairMul thirteenX totalZSquared = xRight"),
        ("y_left", "pairMul totalY thirteenZCubed = yLeft"),
        ("y_right", "pairMul thirteenY totalZCubed = yRight"),
        ("x_agrees", "xLeft = xRight"),
        ("y_agrees", "yLeft = yRight"),
    ]
    for index, (name, proposition) in enumerate(checks):
        module = f"SchoofPsi17ScanCross{index}"
        proof = f"""import SchoofPsi17ScanData
import SchoofPsi17FastPair

/-! Kernel-checked Psi-17 projective trace cross-product. -/
namespace Cryptopals.{module}

open Cryptopals.SchoofPsi17ScanData
open Cryptopals.SchoofPsi17FastPair (pairMul)
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem {name} : {proposition} := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.{module}
"""
        put(LEAN / f"{module}.lean", proof, args.check_lean)
    lakefile = LEAN / "lakefile.toml"
    content = lakefile.read_text(encoding="utf-8")
    for module in ["SchoofPsi17ScanData", *[f"SchoofPsi17ScanCross{i}"
                      for i in range(len(checks))]]:
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {module}")
            content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(content, encoding="utf-8")
    print("Generated full-ring Psi-17 trace-13 projective certificate proposals")


if __name__ == "__main__":
    main()
