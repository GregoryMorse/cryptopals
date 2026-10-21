"""Specialize the checked Psi-13 Frobenius point bridges to Psi-17.

Lean still verifies each resulting geometric theorem and the independent
Psi-17 scan-to-ladder array comparisons.
"""

from __future__ import annotations

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
MODULES = ("FirstPointMeaning", "SecondPointMeaning", "SourcePointBridge")
ARRAYS = {
    "firstXPower": "firstX.constant",
    "firstYMultiplier": "firstY.timesY",
    "secondXPower": "secondX.constant",
    "secondYMultiplier": "secondY.timesY",
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    for suffix in MODULES:
        source = (LEAN / f"SchoofPsi13{suffix}.lean").read_text(
            encoding="utf-8")
        content = source.replace("SchoofPsi13", "SchoofPsi17")
        content = content.replace("thirteenth-torsion", "seventeenth-torsion")
        content = content.replace("(13 : ℤ)", "(17 : ℤ)")
        for old, new in ARRAYS.items():
            content = content.replace(f"SchoofPsi17ScanData.{old}",
                                      f"SchoofPsi17ScanData.{new}")
        output = LEAN / f"SchoofPsi17{suffix}.lean"
        if args.check_lean:
            if output.read_text(encoding="utf-8") != content:
                raise SystemExit(f"Generated source differs: {output}")
        elif not output.exists() or output.read_text(encoding="utf-8") != content:
            output.write_text(content, encoding="utf-8")
    lakefile = LEAN / "lakefile.toml"
    content = lakefile.read_text(encoding="utf-8")
    for suffix in MODULES:
        module = f"SchoofPsi17{suffix}"
        block = f'[[lean_lib]]\nname = "{module}"\n'
        if block not in content:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {module}")
            content += "\n" + block
    if not args.check_lean:
        lakefile.write_text(content, encoding="utf-8")
    print("Generated Psi-17 Frobenius point-meaning proof obligations")


if __name__ == "__main__":
    main()
