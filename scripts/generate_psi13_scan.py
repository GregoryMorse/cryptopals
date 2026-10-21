"""Propose the minimal Psi-13 trace scan π²(P) + π(P) = P.

Lean checks the Frobenius ladders, projective products and curve-group
interpretation separately; these generated arrays carry no authority.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial  # noqa: E402
from Python.Set8.schoof import _TorsionComponent  # noqa: E402
from generate_psi13_classical_source import array  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933


def lean_list(value: tuple[int, ...]) -> str:
    return "[" + ", ".join(map(str, value)) + "]"


def lean_pair(value: tuple[tuple[int, ...], tuple[int, ...]]) -> str:
    return f"⟨{lean_list(value[0])}, {lean_list(value[1])}⟩"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    ring = _TorsionComponent(
        FIELD, -95051, 11279326,
        division_polynomial(13, -95051, 11279326, FIELD),
    )
    origin = (ring.x, ring.y, ring.one)
    first, second = ring.frobenius_points(FIELD)
    total = ring.add_points(first, second)
    if not ring.same_point(total, origin) or total[2] == ring.zero:
        raise ArithmeticError("Psi-13 trace scan did not select -1")
    xpower = array("SchoofPsi13XStage177.lean", "value1")
    yratio = array("SchoofPsi13YRatioStage175.lean", "value1")
    xsquare = array("SchoofPsi13XSquareStage177.lean", "value1")
    yconjugate = array("SchoofPsi13YConjugateStage177.lean", "value1")
    if (first[0][0] != xpower or first[1][1] != yratio
            or second[0][0] != xsquare
            or second[1][1] != ring.polys.mul(yratio, yconjugate)):
        raise ArithmeticError("scan coordinates disagree with power ladders")
    z_squared = ring.mul(total[2], total[2])
    z_cubed = ring.mul(total[2], z_squared)
    x_right = ring.mul(origin[0], z_squared)
    y_right = ring.mul(origin[1], z_cubed)
    if total[0] != x_right or total[1] != y_right:
        raise ArithmeticError("projective cross-products disagree")
    pairs = {
        "origin": origin,
        "first": first,
        "second": second,
        "total": total,
    }
    values = {
        "zSquared": z_squared,
        "zCubed": z_cubed,
        "xRight": x_right,
        "yRight": y_right,
    }
    lines = [
        "import SchoofTorsionRing",
        "",
        "/-! Untrusted Ψ₁₃ quotient arrays for π²(P) + π(P) = P. -/",
        "namespace Cryptopals.SchoofPsi13ScanData",
        "",
        f"def firstXPower : List Int := {lean_list(first[0][0])}",
        f"def firstYMultiplier : List Int := {lean_list(first[1][1])}",
        f"def secondXPower : List Int := {lean_list(second[0][0])}",
        f"def secondYMultiplier : List Int := {lean_list(second[1][1])}",
        "",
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
            f"def {name} : Cryptopals.SchoofTorsionRing.Pair (List Int) := "
            f"{lean_pair(value)}"
        )
    lines.extend(["", "end Cryptopals.SchoofPsi13ScanData", ""])
    path = LEAN / "SchoofPsi13ScanData.lean"
    content = "\n".join(lines)
    if args.check_lean:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")
    checks = [
        ("z_squared", "Cryptopals.SchoofPsi13FastPair.pairMul totalZ totalZ = zSquared"),
        ("z_cubed", "Cryptopals.SchoofPsi13FastPair.pairMul totalZ zSquared = zCubed"),
        ("x_right", "Cryptopals.SchoofPsi13FastPair.pairMul originX zSquared = xRight"),
        ("y_right", "Cryptopals.SchoofPsi13FastPair.pairMul originY zCubed = yRight"),
        ("x_agrees", "totalX = xRight"),
        ("y_agrees", "totalY = yRight"),
    ]
    for index, (name, proposition) in enumerate(checks):
        module = f"SchoofPsi13ScanCross{index}"
        proof = (
            "import SchoofPsi13ScanData\nimport SchoofPsi13FastPair\n\n"
            "/-! Kernel-checked Ψ₁₃ projective trace cross-product. -/\n"
            f"namespace Cryptopals.{module}\n\n"
            "open Cryptopals.SchoofPsi13ScanData\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            f"theorem {name} : {proposition} := by\n"
            + "  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel\n"
            + f"\nend Cryptopals.{module}\n"
        )
        stage_path = LEAN / f"{module}.lean"
        if args.check_lean:
            if stage_path.read_text(encoding="utf-8") != proof:
                raise SystemExit(f"Generated Lean source differs: {stage_path}")
        elif not stage_path.exists() or stage_path.read_text(encoding="utf-8") != proof:
            stage_path.write_text(proof, encoding="utf-8")
    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    for name in ["SchoofPsi13ScanData", *[f"SchoofPsi13ScanCross{i}"
                  for i in range(len(checks))]]:
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in lake_content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {name}")
            lake_content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print("Generated minimal Psi-13 projective trace-scan data")


if __name__ == "__main__":
    main()
