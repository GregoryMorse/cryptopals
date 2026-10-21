"""Generate bounded Lean checks for the compact tenth-point factor.

Python supplies candidate coefficient arrays only. Lean checks both products
and relates their operands to previously proved division polynomials.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from generate_psi13_classical_source import array  # noqa: E402

from Python.Set8.division_polynomials import multiply  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi19TenAltFactor"
CHUNK = 3


def save(path: Path, content: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != content:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")


def stage_source(stage: int, *, second: bool, length: int) -> str:
    family = "Outer" if second else "Inner"
    name = f"{PREFIX}{family}Stage{stage}"
    left = "middle" if second else "Cryptopals.SchoofPsi11ElevenData.psi6Square"
    right = (
        "Cryptopals.SchoofPsi17EightXData.psi8SqPsi2"
        if second else "Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square"
    )
    target = "Cryptopals.SchoofPsi19TenAltData.factor" if second else "middle"
    body = "\n".join(
        f"theorem coeff_{index} :\n"
        f"    (denote {left} * denote {right}).coeff {index} =\n"
        f"      (denote {target}).coeff {index} := by\n"
        f"  simp [Polynomial.coeff_mul, {left}, {right}, {target},\n"
        "    denote, castCoefficients]\n"
        "  decide\n"
        for index in range(stage * CHUNK, min((stage + 1) * CHUNK, length))
    )
    return (
        f"import {PREFIX}Data\n\n"
        f"namespace Cryptopals.{name}\n\n"
        "open Cryptopals.SchoofPsi19TenAltFactorData\n"
        "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
        "open Cryptopals.SchoofIntBridge\n"
        "open Polynomial\n\n"
        "set_option maxRecDepth 8192\n"
        "set_option maxHeartbeats 0\n\n"
        f"{body}\n"
        f"end Cryptopals.{name}\n"
    )


def final_source(inner_count: int, outer_count: int) -> str:
    imports = "".join(
        f"import {PREFIX}{family}Stage{stage}\n"
        for family, count in (("Inner", inner_count), ("Outer", outer_count))
        for stage in range(count)
    )
    return imports + f"""
namespace Cryptopals.{PREFIX}Final

open Cryptopals.SchoofPsi19TenAltFactorData
open Cryptopals.SchoofPsi7PublishedBase (denote denote_mul)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev field : ℕ := {FIELD}

private theorem degree (coefficients : List ℤ) (n : ℕ)
    (positive : 0 < coefficients.length)
    (length : coefficients.length = n) :
    (denote coefficients).natDegree < n := by
  have h := fromCoefficients_natDegree_lt_length
    (castCoefficients field coefficients)
      (by simp only [castCoefficients_length]; omega)
  simp only [castCoefficients_length] at h
  change (denote coefficients).natDegree < coefficients.length at h
  rw [length] at h
  exact h

theorem inner_checked :
    denote Cryptopals.SchoofPsi11ElevenData.psi6Square *
      denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square =
        denote middle := by
  apply Polynomial.ext
  intro i
  by_cases within : i < 39
  · interval_cases i
""" + "".join(
        f"    · exact Cryptopals.{PREFIX}InnerStage{i // CHUNK}.coeff_{i}\n"
        for i in range(39)
    ) + """  · rw [Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := Polynomial.natDegree_mul_le
            (p := denote Cryptopals.SchoofPsi11ElevenData.psi6Square)
            (q := denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square)
          have a := degree Cryptopals.SchoofPsi11ElevenData.psi6Square
            33 (by decide) (by decide)
          have b := degree Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square
            7 (by decide) (by decide)
          omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := degree middle 39 (by decide) (by decide); omega)]

theorem outer_checked :
    denote middle *
      denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2 =
        denote Cryptopals.SchoofPsi19TenAltData.factor := by
  apply Polynomial.ext
  intro i
  by_cases within : i < 102
  · interval_cases i
""" + "".join(
        f"    · exact Cryptopals.{PREFIX}OuterStage{i // CHUNK}.coeff_{i}\n"
        for i in range(102)
    ) + f"""  · rw [Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := Polynomial.natDegree_mul_le
            (p := denote middle)
            (q := denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2)
          have a := degree middle 39 (by decide) (by decide)
          have b := degree Cryptopals.SchoofPsi17EightXData.psi8SqPsi2
            64 (by decide) (by decide)
          omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := degree Cryptopals.SchoofPsi19TenAltData.factor 102
            (by decide) (by decide); omega)]

theorem factor_represents :
    denote Cryptopals.SchoofPsi19TenAltData.factor =
      (shortCurve (-95051 : ZMod field) (11279326 : ZMod field)).preΨ (6 : ℤ) ^ 2 *
      (shortCurve (-95051 : ZMod field) (11279326 : ZMod field)).Ψ₂Sq ^ 2 *
      (shortCurve (-95051 : ZMod field) (11279326 : ZMod field)).ΨSq (8 : ℤ) := by
  rw [← outer_checked, ← inner_checked]
  rw [Cryptopals.SchoofPsi11ClassicalFinal.psi6_square_represents,
    Cryptopals.SchoofPsi7Published.psi2_square_represents,
    Cryptopals.SchoofPsi17NineSquareMeaning.psi8_sq_psi2_represents]
end Cryptopals.{PREFIX}Final
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--stages", type=int, nargs="*", default=[0, 12, 33])
    args = parser.parse_args()
    psi6 = array("SchoofPsi11ElevenData.lean", "psi6Square")
    psi2 = array("SchoofPsi7PublishedRecurrenceData.lean", "psi2Square")
    psi8 = array("SchoofPsi17EightXData.lean", "psi8SqPsi2")
    middle = multiply(psi6, psi2, FIELD)
    factor = multiply(middle, psi8, FIELD)
    assert len(middle) == 39 and len(factor) == 102
    assert factor == array("SchoofPsi19TenAltData.lean", "factor")
    data = (
        "import SchoofPsi19TenAltData\n"
        "import SchoofPsi11ClassicalFinal\n"
        "import SchoofPsi17NineSquareMeaning\n\n"
        f"namespace Cryptopals.{PREFIX}Data\n"
        f"def middle : List ℤ := [{', '.join(map(str, middle))}]\n"
        f"end Cryptopals.{PREFIX}Data\n"
    )
    lakefile = LEAN / "lakefile.toml"
    lake = lakefile.read_text(encoding="utf-8")
    blocks: list[tuple[str, str]] = [(f"{PREFIX}Data", data)]
    for family, length in (("Inner", 39), ("Outer", 102)):
        count = (length + CHUNK - 1) // CHUNK
        for stage in (range(count) if args.all else args.stages):
            if stage >= count:
                continue
            blocks.append((
                f"{PREFIX}{family}Stage{stage}",
                stage_source(stage, second=family == "Outer", length=length),
            ))
    if args.all:
        blocks.append((f"{PREFIX}Final", final_source(13, 34)))
    for name, source in blocks:
        save(LEAN / f"{name}.lean", source, args.check_lean)
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in lake:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target: {name}")
            lake += "\n" + block
            if "Stage" in name:
                lake += 'moreLeanArgs = ["-M", "4096"]\n'
    if not args.check_lean:
        lakefile.write_text(lake.rstrip() + "\n", encoding="utf-8")
    print(f"Generated {len(blocks)} bounded factor modules")


if __name__ == "__main__":
    main()
