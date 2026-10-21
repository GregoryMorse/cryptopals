"""Check the remaining reduced 9P identity by list arithmetic in Lean."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import add, multiply  # noqa: E402
from generate_psi13_classical_source import array  # noqa: E402
from generate_psi13_scan import lean_list  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi17NineBalance"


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
    q2 = array("SchoofPsi17NineProductsData.lean", "qSquare")
    sl = array("SchoofPsi17ClassicalData.lean", "seventeenLeft")
    sr = array("SchoofPsi17ClassicalData.lean", "seventeenRight")
    fp = array("SchoofPsi17NineProductsData.lean", "factorProduct")
    shift = multiply((0, 3), fp, FIELD)
    if add(add(q2, sl, FIELD), sr, FIELD) != shift:
        raise ArithmeticError("reduced 9P balance failed")
    data = (
        "import SchoofPsi17NineProductsData\n\n"
        f"namespace Cryptopals.{PREFIX}Data\n\n"
        f"def shiftedFactor : List Int := {lean_list(shift)}\n\n"
        f"end Cryptopals.{PREFIX}Data\n"
    )
    save(LEAN / f"{PREFIX}Data.lean", data, args.check_lean)
    common = (
        f"open Cryptopals.{PREFIX}Data\n"
        "open Cryptopals.SchoofPsi17NineProductsData (qSquare factorProduct)\n"
        "open Cryptopals.SchoofPsi17ClassicalData (seventeenLeft seventeenRight)\n"
        "open Cryptopals.SchoofIntBridge\n"
        f"private abbrev field : Nat := {FIELD}\n"
        "set_option maxRecDepth 8192\n"
        "set_option maxHeartbeats 0\n\n"
    )
    checks = {
        "Shift": "multiplyIntegerLoops field [0, 3] factorProduct = shiftedFactor",
        "Sum": "sourceIntegerAdd field\n"
               "    (sourceIntegerAdd field qSquare seventeenLeft)\n"
               "    seventeenRight = shiftedFactor",
    }
    for suffix, statement in checks.items():
        name = f"{PREFIX}{suffix}"
        source = (
            f"import {PREFIX}Data\n\n"
            f"namespace Cryptopals.{name}\n\n"
            + common +
            f"theorem checked : {statement} := by\n"
            "  decide +kernel\n\n"
            f"end Cryptopals.{name}\n"
        )
        save(LEAN / f"{name}.lean", source, args.check_lean)
    lakefile = LEAN / "lakefile.toml"
    content = lakefile.read_text(encoding="utf-8")
    for name in (f"{PREFIX}Data", *(f"{PREFIX}{s}" for s in checks)):
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {name}")
            content += "\n" + block
        if name.endswith(("Shift", "Sum")):
            cap = 'moreLeanArgs = ["-M", "4096"]\n'
            section = content.split(block, 1)[1].split("[[lean_lib]]", 1)[0]
            if cap not in section:
                if args.check_lean:
                    raise SystemExit(f"Missing memory cap: {name}")
                content = content.replace(block, block + cap)
    if not args.check_lean:
        lakefile.write_text(content, encoding="utf-8")
    print("Generated two reduced 9P list checks")


if __name__ == "__main__":
    main()
