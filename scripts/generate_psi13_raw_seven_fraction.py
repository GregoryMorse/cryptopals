"""Check the global seventh-coordinate factorization X7=Phi7 Q², Z7=Psi7 Q."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import add, divide, multiply, negate  # noqa: E402
from Python.Set8.schoof import _TorsionRing  # noqa: E402
from generate_psi13_classical_source import array  # noqa: E402
from generate_psi13_scan import lean_list  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi13RawSevenFraction"
DATA = f"Cryptopals.{PREFIX}Data"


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
    ring = _TorsionRing(FIELD, -95051, 11279326, (0,) * 256 + (1,))
    origin = (ring.x, ring.y, ring.one)
    two = ring.double(origin)
    three = ring.add_points(origin, two)
    four = ring.double(two)
    seven = ring.add_points(three, four)
    psi6 = array("SchoofPsi11SixData.lean", "coefficients")
    psi8 = array("SchoofPsi13ClassicalData.lean", "psi8")
    psi7 = array("SchoofPsi7PublishedData.lean", "coefficients")
    psi7_sq = array("SchoofPsi13ClassicalData.lean", "psi7Square")
    psi2 = array("SchoofPsi7PublishedRecurrenceData.lean", "psi2")
    q, remainder = divide(seven[2][0], psi7, FIELD)
    if remainder or seven[2][1]:
        raise ArithmeticError("seventh Z is not Psi7 times Q")
    psi6_psi8 = multiply(psi6, psi8, FIELD)
    psi6_psi8_psi2 = multiply(psi6_psi8, psi2, FIELD)
    x_psi7_sq = multiply((0, 1), psi7_sq, FIELD)
    phi7 = add(x_psi7_sq, negate(psi6_psi8_psi2, FIELD), FIELD)
    q_sq = multiply(q, q, FIELD)
    z_rebuilt = multiply(psi7, q, FIELD)
    x_rebuilt = multiply(phi7, q_sq, FIELD)
    if z_rebuilt != seven[2][0] or x_rebuilt != seven[0][0]:
        raise ArithmeticError("seventh coordinate factorization fails")
    values = {"q": q, "psi6Psi8": psi6_psi8,
              "psi6Psi8Psi2": psi6_psi8_psi2,
              "xPsi7Sq": x_psi7_sq, "phi7": phi7,
              "qSq": q_sq, "zRebuilt": z_rebuilt,
              "xRebuilt": x_rebuilt}
    checks = [
        ("psi6Psi8", "multiplyIntegerLoops field psi6 psi8", len(psi6) * len(psi8)),
        ("psi6Psi8Psi2", "multiplyIntegerLoops field psi6Psi8 psi2", len(psi6_psi8) * len(psi2)),
        ("xPsi7Sq", "multiplyIntegerLoops field [0, 1] psi7Square", 2 * len(psi7_sq)),
        ("phi7", "sourceIntegerDifference field xPsi7Sq psi6Psi8Psi2", 0),
        ("qSq", "multiplyIntegerLoops field q q", len(q) * len(q)),
        ("zRebuilt", "multiplyIntegerLoops field psi7 q", len(psi7) * len(q)),
        ("xRebuilt", "multiplyIntegerLoops field phi7 qSq", len(phi7) * len(q_sq)),
    ]
    data = (
        "import SchoofPsi13ClassicalData\n"
        "import SchoofPsi13ScalarData\n\n"
        "/-! Untrusted arrays for global seventh-coordinate factorization. -/\n"
        f"namespace {DATA}\n\n"
        + "\n".join(
            f"def {name} : List Int := {lean_list(value)}"
            for name, value in values.items()
        )
        + f"\n\nend {DATA}\n"
    )
    save(LEAN / f"{PREFIX}Data.lean", data, args.check_lean)
    modules = [f"{PREFIX}Data"]
    for index, (name, expression, _cost) in enumerate(checks):
        module = f"{PREFIX}Step{index}"
        content = (
            f"import {PREFIX}Data\n\n"
            f"namespace Cryptopals.{module}\n"
            "open Cryptopals.SchoofIntBridge\n"
            "open Cryptopals.SchoofPsi13ClassicalData\n"
            "open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi2)\n"
            f"open {DATA}\n"
            f"private abbrev field : Nat := {FIELD}\n"
            "set_option maxRecDepth 8192\n"
            "set_option maxHeartbeats 0\n\n"
            f"theorem checked : {expression} = {name} := by\n"
            "  decide +kernel\n\n"
            f"end Cryptopals.{module}\n"
        )
        save(LEAN / f"{module}.lean", content, args.check_lean)
        modules.append(module)
    final_module = f"{PREFIX}Final"
    final = (
        f"import {PREFIX}Step5\nimport {PREFIX}Step6\n\n"
        f"namespace Cryptopals.{final_module}\n"
        "open Cryptopals.SchoofIntBridge\n"
        "open Cryptopals.SchoofPsi13ClassicalData\n"
        "open Cryptopals.SchoofPsi13ScalarData (seven)\n"
        f"open {DATA}\n"
        f"private abbrev field : Nat := {FIELD}\n\n"
        "theorem seventh_z_factor :\n"
        "    multiplyIntegerLoops field psi7 q = seven.z.constant := by\n"
        f"  rw [Cryptopals.{PREFIX}Step5.checked]\n"
        "  rfl\n\n"
        "theorem seventh_x_factor :\n"
        "    multiplyIntegerLoops field phi7 qSq = seven.x.constant := by\n"
        f"  rw [Cryptopals.{PREFIX}Step6.checked]\n"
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
        if module.startswith(f"{PREFIX}Step"):
            index = int(module.removeprefix(f"{PREFIX}Step"))
            cost = checks[index][2]
            if cost > 400:
                memory = 4096 if cost > 1000 else 3072
                cap = f'moreLeanArgs = ["-M", "{memory}"]\n'
                segment = lake_content.split(block, 1)[1].split("[[lean_lib]]", 1)[0]
                if cap not in segment:
                    if args.check_lean:
                        raise SystemExit(f"Missing {memory} MB cap: {module}")
                    lake_content = lake_content.replace(block, block + cap)
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print("Generated seven checks for global seventh-coordinate factorization")


if __name__ == "__main__":
    main()
