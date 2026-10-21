"""Check Q = 16 Psi3 prePsi4 f² for the global 7P factorization."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Python.Set8.division_polynomials import multiply  # noqa: E402
from generate_psi13_classical_source import array  # noqa: E402
from generate_psi13_scan import lean_list  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi13RawSevenQ"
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
    psi3 = array("SchoofPsi7PublishedRecurrenceData.lean", "psi3")
    psi4 = array("SchoofPsi7PublishedRecurrenceData.lean", "psi4")
    cubic = (11279326, -95051, 0, 1)
    q = array("SchoofPsi13RawSevenFractionData.lean", "q")
    cubic_sq = multiply(cubic, cubic, FIELD)
    psi3_psi4 = multiply(psi3, psi4, FIELD)
    base = multiply(psi3_psi4, cubic_sq, FIELD)
    if multiply((16,), base, FIELD) != q:
        raise ArithmeticError("Q factorization fails")
    values = {"cubicSq": cubic_sq, "psi3Psi4": psi3_psi4,
              "base": base}
    expressions = [
        ("cubicSq", "multiplyIntegerLoops field cubic cubic"),
        ("psi3Psi4", "multiplyIntegerLoops field psi3 psi4"),
        ("base", "multiplyIntegerLoops field psi3Psi4 cubicSq"),
        ("q", "multiplyIntegerLoops field [16] base"),
    ]
    data = (
        "import SchoofPsi13RawSevenFractionData\n"
        "import SchoofPsi13FastPair\n\n"
        f"namespace {DATA}\n\n"
        + "\n".join(
            f"def {name} : List Int := {lean_list(value)}"
            for name, value in values.items()
        )
        + f"\n\nend {DATA}\n"
    )
    save(LEAN / f"{PREFIX}Data.lean", data, args.check_lean)
    modules = [f"{PREFIX}Data"]
    for index, (name, expression) in enumerate(expressions):
        module = f"{PREFIX}Step{index}"
        content = (
            f"import {PREFIX}Data\n\n"
            f"namespace Cryptopals.{module}\n"
            "open Cryptopals.SchoofIntBridge\n"
            "open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi3 psi4)\n"
            "open Cryptopals.SchoofPsi13FastPair (cubic)\n"
            "open Cryptopals.SchoofPsi13RawSevenFractionData (q)\n"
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
    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    for module in modules:
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in lake_content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {module}")
            lake_content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(lake_content, encoding="utf-8")
    print("Generated four checks for the seventh-coordinate common factor")


if __name__ == "__main__":
    main()
