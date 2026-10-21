"""Compose checked Psi-17 source operations with complete host branches."""

from __future__ import annotations

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
J = "Cryptopals.SchoofPsi17JacobianSource"
S = "Cryptopals.SchoofPsi17ScalarData"
F = "Cryptopals.SchoofPsi17Finite"
OPERATIONS = (
    ("Two", "double", f"{J}.origin", None, f"{S}.two", "SchoofPsi17ScalarTwo"),
    ("Four", "double", f"{S}.two", None, f"{S}.four", "SchoofPsi17ScalarFour"),
    ("Eight", "double", f"{S}.four", None, f"{S}.eight", "SchoofPsi17ScalarEight"),
    ("Ten", "add", f"{S}.two", f"{S}.eight", f"{S}.ten", "SchoofPsi17ScalarTen"),
    ("FirstTwo", "double", f"{J}.first", None, f"{S}.firstTwo",
     "SchoofPsi17ScalarFirstTwo"),
    ("FirstFour", "double", f"{S}.firstTwo", None, f"{S}.firstFour",
     "SchoofPsi17ScalarFirstFour"),
    ("FirstEight", "double", f"{S}.firstFour", None, f"{S}.firstEight",
     "SchoofPsi17ScalarFirstEight"),
    ("FirstFive", "add", f"{J}.first", f"{S}.firstFour",
     f"{S}.firstFive", "SchoofPsi17ScalarFirstFive"),
    ("FirstThirteen", "add", f"{S}.firstFive", f"{S}.firstEight",
     f"{S}.firstThirteen", "SchoofPsi17ScalarFirstThirteen"),
    ("Total", "add", f"{J}.second", f"{S}.ten", f"{J}.total",
     "SchoofPsi17TotalAddFinal"),
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    imports = [
        "import SchoofPsi17SourceDoubleHost",
        "import SchoofPsi17SourceAddHost",
        "import SchoofPsi17Finite",
    ] + [f"import {module}" for *_, module in OPERATIONS]
    lines = imports + [
        "", "/-! Each checked source point selects the actual complete",
        "    projective group-law branch at every Psi-17 root. -/",
        "namespace Cryptopals.SchoofPsi17HostPath", "",
        "open Cryptopals.SchoofPsi17JacobianMeaning",
        "open Cryptopals.SchoofProjective", "",
        "private abbrev field : ℕ := 233970423115425145524320034830162017933",
        "",
    ]
    for name, kind, left, right, output, checker in OPERATIONS:
        word = name[0].lower() + name[1:]
        operation = (f"doubleHost (hom (-95051 : ZMod field)) "
                     f"(denotePoint hom x y {left})" if kind == "double" else
                     f"addHost (hom (-95051 : ZMod field)) "
                     f"(denotePoint hom x y {left}) "
                     f"(denotePoint hom x y {right})")
        source = (f"Cryptopals.SchoofPsi17SourceDoubleHost."
                  f"checked_double_is_host_at_root" if kind == "double" else
                  f"Cryptopals.SchoofPsi17SourceAddHost."
                  f"checked_add_is_host_at_root")
        args_source = (f"{left} {output}" if kind == "double" else
                       f"{left} {right} {output}")
        lines.extend([
            f"theorem {word}_is_host_{kind}",
            "    {K : Type*} [Field K] [DecidableEq K]",
            "    (hom : ZMod field →+* K) (x y : K)",
            "    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)",
            "    (curve : y * y =",
            "      (Cryptopals.SchoofTorsionRing.fromCoefficients",
            "        (Cryptopals.SchoofIntBridge.castCoefficients field",
            "          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :",
            f"    denotePoint hom x y {output} =", f"      {operation} :=",
            f"  {source}",
            f"    hom x y root curve {args_source}",
            f"    Cryptopals.{checker}.checked",
            f"    ({F}.{word}_finite hom x y root curve)", "",
        ])
    lines.extend(["end Cryptopals.SchoofPsi17HostPath", ""])
    content = "\n".join(lines)
    output = LEAN / "SchoofPsi17HostPath.lean"
    if args.check_lean:
        if output.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated source differs: {output}")
    elif not output.exists() or output.read_text(encoding="utf-8") != content:
        output.write_text(content, encoding="utf-8")
    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    block = '[[lean_lib]]\nname = "SchoofPsi17HostPath"\n'
    if block not in lake_content:
        if args.check_lean:
            raise SystemExit("Missing Lake target SchoofPsi17HostPath")
        lakefile.write_text(lake_content + "\n" + block, encoding="utf-8")
    print("Generated ten Psi-17 source-to-host branch theorems")


if __name__ == "__main__":
    main()
