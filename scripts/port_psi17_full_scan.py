"""Adapt the checked Psi-13 full-torsion transport to the Psi-17 trace scan."""

from __future__ import annotations

import argparse
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"


def replace_once(content: str, old: str, new: str) -> str:
    if content.count(old) != 1:
        raise RuntimeError(f"Expected exactly one occurrence: {old}")
    return content.replace(old, new)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    content = (LEAN / "SchoofPsi13FullScan.lean").read_text(encoding="utf-8")
    content = content.replace("SchoofPsi13", "SchoofPsi17")
    content = content.replace("thirteen", "seventeen")
    content = content.replace("Ψ₁₃", "Ψ₁₇")
    content = re.sub(r"(?<!\d)13(?!\d)", "17", content)
    scan_statement = "frobenius (frobenius point) + frobenius point = point := by"
    if content.count(scan_statement) != 2:
        raise RuntimeError("Expected two full-scan statements")
    content = content.replace(scan_statement,
        "frobenius (frobenius point) + 10 • point = "
        "13 • frobenius point := by")
    content = replace_once(
        content,
        "change frobenius (frobenius 0) + frobenius 0 =\n",
        "change frobenius (frobenius 0) + 10 • (0 : "
        "(shortCurve ((-95051 : ℤ) : K)\n"
        "          ((11279326 : ℤ) : K)).Point) =\n",
    )
    content = replace_once(
        content,
        "=\n        (0 : (shortCurve ((-95051 : ℤ) : K)\n"
        "          ((11279326 : ℤ) : K)).Point)\n      simp",
        "=\n        13 • frobenius 0\n      simp",
    )
    content = replace_once(
        content,
        "      exact (add_comm _ _).trans scan",
        "      exact scan",
    )
    content = content.replace(
        "AddSubgroup.coe_add] using scan",
        "AddSubgroup.coe_add, AddSubgroup.coe_nsmul] using scan",
    )
    output = LEAN / "SchoofPsi17FullScan.lean"
    if args.check_lean:
        if output.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated source differs: {output}")
    elif not output.exists() or output.read_text(encoding="utf-8") != content:
        output.write_text(content, encoding="utf-8")
    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    block = '[[lean_lib]]\nname = "SchoofPsi17FullScan"\n'
    if block not in lake_content:
        if args.check_lean:
            raise SystemExit("Missing Lake target SchoofPsi17FullScan")
        lakefile.write_text(lake_content + "\n" + block, encoding="utf-8")
    print("Generated Psi-17 full-torsion transport proof obligation")


if __name__ == "__main__":
    main()
