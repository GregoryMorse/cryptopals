"""Propose a checked Jacobian x-coordinate equality for 6P and 7P.

All arrays are untrusted. Lean checks each quotient multiplication and the
resulting equality in separate kernel-checked modules.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import division_polynomial  # noqa: E402
from Python.Set8.schoof import _TorsionComponent  # noqa: E402
from generate_psi13_scan import lean_pair  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi13ScalarCross"
NAMESPACE = f"Cryptopals.{PREFIX}Data"


def save(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    ring = _TorsionComponent(
        FIELD, -95051, 11279326,
        division_polynomial(13, -95051, 11279326, FIELD),
    )
    origin = (ring.x, ring.y, ring.one)
    two = ring.double(origin)
    three = ring.add_points(origin, two)
    four = ring.double(two)
    six = ring.double(three)
    seven = ring.add_points(three, four)
    six_z_sq = ring.mul(six[2], six[2])
    seven_z_sq = ring.mul(seven[2], seven[2])
    left = ring.mul(six[0], seven_z_sq)
    right = ring.mul(seven[0], six_z_sq)
    if left != right:
        raise ArithmeticError("6P and 7P have different x coordinates")
    values = {"sixZSq": six_z_sq, "sevenZSq": seven_z_sq,
              "left": left, "right": right}
    expressions = {
        "SixZSq": "pairMul six.z six.z",
        "SevenZSq": "pairMul seven.z seven.z",
        "Left": "pairMul six.x sevenZSq",
        "Right": "pairMul seven.x sixZSq",
    }
    data = (
        "import SchoofPsi13ScalarData\n\n"
        "/-! Untrusted cross-X arrays for 6P and 7P. -/\n"
        f"namespace {NAMESPACE}\n\n"
        + "\n".join(
            f"def {name} : Cryptopals.SchoofTorsionRing.Pair (List Int) := "
            f"{lean_pair(value)}"
            for name, value in values.items()
        )
        + f"\n\nend {NAMESPACE}\n"
    )
    save(LEAN / f"{PREFIX}Data.lean", data, args.check_lean)
    modules = [f"{PREFIX}Data"]
    for name, expression in expressions.items():
        module = f"{PREFIX}{name}"
        content = (
            f"import {PREFIX}Data\n\n"
            f"namespace Cryptopals.{module}\n"
            "open Cryptopals.SchoofPsi13JacobianSource\n"
            "open Cryptopals.SchoofPsi13ScalarData\n"
            f"open {NAMESPACE}\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            f"theorem checked : {expression} = {name[0].lower() + name[1:]} := by\n"
            "  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel\n\n"
            f"end Cryptopals.{module}\n"
        )
        save(LEAN / f"{module}.lean", content, args.check_lean)
        modules.append(module)
    final_module = f"{PREFIX}Final"
    final = (
        "".join(f"import {module}\n" for module in modules[1:])
        + "\n"
        f"namespace Cryptopals.{final_module}\n"
        "open Cryptopals.SchoofPsi13JacobianSource\n"
        "open Cryptopals.SchoofPsi13ScalarData\n"
        f"open {NAMESPACE}\n\n"
        "theorem checked :\n"
        "    pairMul six.x (pairMul seven.z seven.z) =\n"
        "      pairMul seven.x (pairMul six.z six.z) := by\n"
        f"  rw [Cryptopals.{PREFIX}SixZSq.checked,\n"
        f"    Cryptopals.{PREFIX}SevenZSq.checked,\n"
        f"    Cryptopals.{PREFIX}Left.checked,\n"
        f"    Cryptopals.{PREFIX}Right.checked]\n"
        "  rfl\n\n"
        f"end Cryptopals.{final_module}\n"
    )
    save(LEAN / f"{final_module}.lean", final, args.check_lean)
    modules.append(final_module)
    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    for module in modules:
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in lake_content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {module}")
            lake_content += "\n" + block
        if module == f"{PREFIX}Right" and 'moreLeanArgs = ["-M", "4096"]' not in lake_content.split(block, 1)[1].split("[[lean_lib]]", 1)[0]:
            if not args.check_lean:
                lake_content = lake_content.replace(block, block + 'moreLeanArgs = ["-M", "4096"]\n')
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print("Generated checked 6P/7P projective x-coordinate equality")


if __name__ == "__main__":
    main()
