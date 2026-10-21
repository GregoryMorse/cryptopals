"""Package checked Psi-17 Z inverses as geometric finiteness lemmas."""

from __future__ import annotations

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
POINTS = ("Two", "Four", "Eight", "Ten", "FirstTwo", "FirstFour",
          "FirstEight", "FirstFive", "FirstThirteen", "Total")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    args = parser.parse_args()
    lines = [
        "import SchoofPsi17UnitMeaning",
        "import SchoofPsi17JacobianSource", "",
        "/-! Checked quotient inverses make every scalar-path output finite. -/",
        "namespace Cryptopals.SchoofPsi17Finite", "",
        "private abbrev field : ℕ := 233970423115425145524320034830162017933",
        "",
    ]
    for name in POINTS:
        point = ("Cryptopals.SchoofPsi17JacobianSource.total" if name == "Total"
                 else "Cryptopals.SchoofPsi17ScalarData." + name[0].lower() + name[1:])
        unit = f"Cryptopals.SchoofPsi17{name}ZUnit"
        lines.extend([
            f"theorem {name[0].lower() + name[1:]}_finite",
            "    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)",
            "    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)",
            "    (curve : y * y =",
            "      (Cryptopals.SchoofTorsionRing.fromCoefficients",
            "        (Cryptopals.SchoofIntBridge.castCoefficients field",
            "          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x) :",
            "    (Cryptopals.SchoofPsi17JacobianMeaning.denotePoint hom x y",
            f"      {point}).z ≠ 0 := by",
            "  change Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y",
            f"    {unit}.value ≠ 0",
            "  exact Cryptopals.SchoofPsi17UnitMeaning.nonzero_of_checked_inverse",
            f"    hom x y _ _ root curve {unit}.checked", "",
        ])
    lines.append("end Cryptopals.SchoofPsi17Finite")
    lines.append("")
    content = "\n".join(lines)
    output = LEAN / "SchoofPsi17Finite.lean"
    if args.check_lean:
        if output.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated source differs: {output}")
    elif not output.exists() or output.read_text(encoding="utf-8") != content:
        output.write_text(content, encoding="utf-8")
    lakefile = LEAN / "lakefile.toml"
    lake_content = lakefile.read_text(encoding="utf-8")
    block = '[[lean_lib]]\nname = "SchoofPsi17Finite"\n'
    if block not in lake_content:
        if args.check_lean:
            raise SystemExit("Missing Lake target SchoofPsi17Finite")
        lakefile.write_text(lake_content + "\n" + block, encoding="utf-8")
    print("Generated ten Psi-17 finite-point lemmas")


if __name__ == "__main__":
    main()
