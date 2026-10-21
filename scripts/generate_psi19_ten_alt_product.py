"""Generate bounded Lean coefficient checks for Φ10 times the 2P+8P factor."""

from __future__ import annotations

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi19TenAltProduct"
CHUNK = 3
STAGES = 68


def save(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def stage_source(stage: int) -> str:
    name = f"{PREFIX}CoeffStage{stage}"
    body = []
    for index in range(stage * CHUNK, min((stage + 1) * CHUNK, 202)):
        body.append(
            f"theorem coeff_{index} :\n"
            f"    (denote phi10 * denote factor).coeff {index} =\n"
            f"      (denote sourceX).coeff {index} := by\n"
            "  simp [Polynomial.coeff_mul, phi10,\n"
            "    Cryptopals.SchoofPsi19TenAltData.factor, sourceX,\n"
            "    denote, castCoefficients]\n"
            "  decide\n"
        )
    return (
        "import SchoofPsi19TenAltData\n\n"
        f"namespace Cryptopals.{name}\n\n"
        "open Cryptopals.SchoofPsi19TenAltData\n"
        "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
        "open Cryptopals.SchoofIntBridge\n"
        "open Polynomial\n\n"
        "set_option maxRecDepth 8192\n"
        "set_option maxHeartbeats 0\n\n"
        + "\n".join(body)
        + f"\nend Cryptopals.{name}\n"
    )


def final_source() -> str:
    imports = "".join(
        f"import {PREFIX}CoeffStage{stage}\n" for stage in range(STAGES)
    )
    cases = "".join(
        f"    · exact Cryptopals.{PREFIX}CoeffStage{index // CHUNK}.coeff_{index}\n"
        for index in range(202)
    )
    return (
        imports + "\n"
        f"namespace Cryptopals.{PREFIX}Final\n\n"
        "open Cryptopals.SchoofPsi19TenAltData\n"
        "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
        "open Cryptopals.SchoofIntBridge\n"
        "open Cryptopals.SchoofTorsionRing\n"
        "open Polynomial\n\n"
        "set_option maxRecDepth 8192\n"
        "set_option maxHeartbeats 0\n\n"
        f"private abbrev field : ℕ := {FIELD}\n\n"
        "private theorem phi10_degree : (denote phi10).natDegree < 101 := by\n"
        "  have h := fromCoefficients_natDegree_lt_length\n"
        "    (castCoefficients field phi10) (by decide)\n"
        "  simp only [castCoefficients_length] at h\n"
        "  have len : phi10.length = 101 := by decide\n"
        "  rw [len] at h\n"
        "  exact h\n\n"
        "private theorem factor_degree : (denote factor).natDegree < 102 := by\n"
        "  have h := fromCoefficients_natDegree_lt_length\n"
        "    (castCoefficients field factor) (by decide)\n"
        "  simp only [castCoefficients_length] at h\n"
        "  have len : factor.length = 102 := by decide\n"
        "  rw [len] at h\n"
        "  exact h\n\n"
        "private theorem source_degree : (denote sourceX).natDegree < 202 := by\n"
        "  have h := fromCoefficients_natDegree_lt_length\n"
        "    (castCoefficients field sourceX) (by decide)\n"
        "  simp only [castCoefficients_length] at h\n"
        "  have len : sourceX.length = 202 := by decide\n"
        "  rw [len] at h\n"
        "  exact h\n\n"
        "private theorem product_degree :\n"
        "    (denote phi10 * denote factor).natDegree < 202 := by\n"
        "  have h := Polynomial.natDegree_mul_le\n"
        "    (p := denote phi10) (q := denote factor)\n"
        "  have hp := phi10_degree\n"
        "  have hf := factor_degree\n"
        "  omega\n\n"
        "theorem checked : denote phi10 * denote factor = denote sourceX := by\n"
        "  apply Polynomial.ext\n"
        "  intro i\n"
        "  by_cases within : i < 202\n"
        "  · interval_cases i\n"
        + cases +
        "  · rw [Polynomial.coeff_eq_zero_of_natDegree_lt\n"
        "      (by have h := product_degree; omega),\n"
        "      Polynomial.coeff_eq_zero_of_natDegree_lt\n"
        "      (by have h := source_degree; omega)]\n\n"
        f"end Cryptopals.{PREFIX}Final\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--stages", type=int, nargs="*", default=[0, 33, 67])
    args = parser.parse_args()
    stages = list(range(STAGES)) if args.all else args.stages
    if any(not 0 <= stage < STAGES for stage in stages):
        raise SystemExit("stage must be in 0..67")
    lake_path = LEAN / "lakefile.toml"
    lake = lake_path.read_text(encoding="utf-8")
    for stage in stages:
        name = f"{PREFIX}CoeffStage{stage}"
        save(LEAN / f"{name}.lean", stage_source(stage), args.check_lean)
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in lake:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {name}")
            lake += "\n" + block + 'moreLeanArgs = ["-M", "4096"]\n'
    if args.all:
        name = f"{PREFIX}Final"
        save(LEAN / f"{name}.lean", final_source(), args.check_lean)
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in lake:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {name}")
            lake += "\n" + block
    if not args.check_lean:
        lake_path.write_text(lake.rstrip() + "\n", encoding="utf-8")
    print(f"Generated {len(stages)} bounded candidate-product stages")


if __name__ == "__main__":
    main()
