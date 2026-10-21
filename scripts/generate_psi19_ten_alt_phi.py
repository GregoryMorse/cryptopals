"""Kernel-check the candidate Φ₁₀ array against proved division polynomials."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from generate_psi13_classical_source import array  # noqa: E402

from Python.Set8.division_polynomials import add, multiply, negate  # noqa: E402

LEAN = ROOT / "lean"
FIELD = 233970423115425145524320034830162017933
PREFIX = "SchoofPsi19TenAltPhi"
CHUNK = 3
STAGES = 34


def save(path: Path, source: str, check: bool) -> None:
    if check:
        if path.read_text(encoding="utf-8") != source:
            raise SystemExit(f"Generated Lean source differs: {path}")
    elif not path.exists() or path.read_text(encoding="utf-8") != source:
        path.write_text(source, encoding="utf-8")


def stage_source(stage: int) -> str:
    name = f"{PREFIX}CoeffStage{stage}"
    body = "\n".join(
        f"theorem coeff_{index} : (denote phi10).coeff {index} =\n"
        "    (X * (denote Cryptopals.SchoofPsi19ClassicalData.tenSquare *\n"
        "      denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2) -\n"
        "      denote Cryptopals.SchoofPsi17ClassicalData.psi9 *\n"
        "        denote Cryptopals.SchoofPsi11PublishedData.coefficients)"
        f".coeff {index} := by\n"
        "  simp only [Polynomial.coeff_sub, coeff_X_times]\n"
        "  simp [Polynomial.coeff_mul, phi10,\n"
        "    Cryptopals.SchoofPsi19ClassicalData.tenSquare,\n"
        "    Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2,\n"
        "    Cryptopals.SchoofPsi17ClassicalData.psi9,\n"
        "    Cryptopals.SchoofPsi11PublishedData.coefficients,\n"
        "    denote, castCoefficients]\n"
        "  decide\n"
        for index in range(stage * CHUNK, min((stage + 1) * CHUNK, 101))
    )
    return (
        "import SchoofPsi19TenAltData\n"
        "import SchoofPsi19ClassicalFinal\n\n"
        f"namespace Cryptopals.{name}\n\n"
        "open Cryptopals.SchoofPsi19TenAltData\n"
        "open Cryptopals.SchoofPsi7PublishedBase (denote)\n"
        "open Cryptopals.SchoofIntBridge\n"
        "open Polynomial\n\n"
        "set_option maxRecDepth 8192\n"
        "set_option maxHeartbeats 0\n\n"
        "private theorem coeff_X_times (p : Polynomial (ZMod 233970423115425145524320034830162017933))\n"  # noqa: E501
        "    (n : ℕ) : (X * p).coeff n =\n"
        "      if 1 ≤ n then p.coeff (n - 1) else 0 := by\n"
        "  simpa only [pow_one] using Polynomial.coeff_X_pow_mul' p 1 n\n\n"
        f"{body}\n"
        f"end Cryptopals.{name}\n"
    )


def final_source() -> str:
    imports = "".join(f"import {PREFIX}CoeffStage{i}\n" for i in range(STAGES))
    cases = "".join(
        f"    · exact Cryptopals.{PREFIX}CoeffStage{i // CHUNK}.coeff_{i}\n"
        for i in range(101)
    )
    return imports + f"""
namespace Cryptopals.{PREFIX}Final

open Cryptopals.SchoofPsi19TenAltData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev field : ℕ := {FIELD}
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : denote phi10 =
    X * (denote Cryptopals.SchoofPsi19ClassicalData.tenSquare *
      denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2) -
      denote Cryptopals.SchoofPsi17ClassicalData.psi9 *
        denote Cryptopals.SchoofPsi11PublishedData.coefficients := by
  apply Polynomial.ext
  intro i
  by_cases within : i < 101
  · interval_cases i
{cases}  · have phiBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field phi10) (by decide)
    have tenBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field Cryptopals.SchoofPsi19ClassicalData.tenSquare)
      (by decide)
    have twoBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2)
      (by decide)
    have nineBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field Cryptopals.SchoofPsi17ClassicalData.psi9)
      (by decide)
    have elevenBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field Cryptopals.SchoofPsi11PublishedData.coefficients)
      (by decide)
    simp only [castCoefficients_length] at phiBound tenBound
    simp only [castCoefficients_length] at twoBound nineBound elevenBound
    have lengths : phi10.length = 101 ∧
        Cryptopals.SchoofPsi19ClassicalData.tenSquare.length = 97 ∧
        Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2.length = 4 ∧
        Cryptopals.SchoofPsi17ClassicalData.psi9.length = 41 ∧
        Cryptopals.SchoofPsi11PublishedData.coefficients.length = 61 := by decide
    rcases lengths with ⟨hphi, hten, htwo, hnine, heleven⟩
    rw [hphi] at phiBound
    rw [hten] at tenBound
    rw [htwo] at twoBound
    rw [hnine] at nineBound
    rw [heleven] at elevenBound
    change (denote phi10).natDegree < 101 at phiBound
    change (denote Cryptopals.SchoofPsi19ClassicalData.tenSquare).natDegree < 97
      at tenBound
    change (denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2).natDegree < 4
      at twoBound
    change (denote Cryptopals.SchoofPsi17ClassicalData.psi9).natDegree < 41
      at nineBound
    change (denote Cryptopals.SchoofPsi11PublishedData.coefficients).natDegree < 61
      at elevenBound
    have tenProductBound := Polynomial.natDegree_mul_le
      (p := denote Cryptopals.SchoofPsi19ClassicalData.tenSquare)
      (q := denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2)
    have xBound : (X : Polynomial (ZMod field)).natDegree = 1 :=
      natDegree_X
    have xProductBound := Polynomial.natDegree_mul_le
      (p := (X : Polynomial (ZMod field)))
      (q := denote Cryptopals.SchoofPsi19ClassicalData.tenSquare *
        denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2)
    have nineProductBound := Polynomial.natDegree_mul_le
      (p := denote Cryptopals.SchoofPsi17ClassicalData.psi9)
      (q := denote Cryptopals.SchoofPsi11PublishedData.coefficients)
    have diffBound := Polynomial.natDegree_sub_le
      (X * (denote Cryptopals.SchoofPsi19ClassicalData.tenSquare *
        denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2))
      (denote Cryptopals.SchoofPsi17ClassicalData.psi9 *
        denote Cryptopals.SchoofPsi11PublishedData.coefficients)
    rw [Polynomial.coeff_eq_zero_of_natDegree_lt
      (by change (denote phi10).natDegree < 101 at phiBound; omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt (by omega)]

theorem phi10_represents : denote phi10 = W.Φ (10 : ℤ) := by
  have h := checked
  rw [Cryptopals.SchoofPsi19ClassicalFinal.ten_square_represents,
    Cryptopals.SchoofPsi7PublishedBase.psi2_represents,
    Cryptopals.SchoofPsi17ClassicalFinal.psi9_represents,
    Cryptopals.SchoofPsi11ClassicalFinal.published_psi11_represents_classical]
    at h
  have formula : W.Φ (10 : ℤ) =
      X * (W.preΨ (10 : ℤ) ^ 2 * W.Ψ₂Sq) -
        W.preΨ (9 : ℤ) * W.preΨ (11 : ℤ) := by
    simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
      show Even (10 : ℤ) by decide, ↓reduceIte, Int.reduceAdd,
      Int.reduceSub]
    ring
  rw [formula]
  convert h using 1

end Cryptopals.{PREFIX}Final
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-lean", action="store_true")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--stages", type=int, nargs="*", default=[0, 16, 33])
    args = parser.parse_args()
    ten_square = array("SchoofPsi19ClassicalData.lean", "tenSquare")
    psi2 = array("SchoofPsi7PublishedRecurrenceData.lean", "psi2")
    psi9 = array("SchoofPsi17ClassicalData.lean", "psi9")
    psi11 = array("SchoofPsi11PublishedData.lean", "coefficients")
    left = multiply((0, 1), multiply(ten_square, psi2, FIELD), FIELD)
    right = multiply(psi9, psi11, FIELD)
    assert add(left, negate(right, FIELD), FIELD) == array(
        "SchoofPsi19TenAltData.lean", "phi10"
    )
    stages = range(STAGES) if args.all else args.stages
    lakefile = LEAN / "lakefile.toml"
    lake = lakefile.read_text(encoding="utf-8")
    for stage in stages:
        if not 0 <= stage < STAGES:
            raise SystemExit(f"Invalid stage {stage}")
        name = f"{PREFIX}CoeffStage{stage}"
        save(LEAN / f"{name}.lean", stage_source(stage), args.check_lean)
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in lake:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {name}")
            lake += "\n" + block + 'moreLeanArgs = ["-M", "4096"]\n'
    if args.all:
        name = f"{PREFIX}Final"
        save(LEAN / f"{name}.lean", final_source(), args.check_lean)
        block = f'[[lean_lib]]\nname = "{name}"\n'
        if block not in lake:
            if args.check_lean:
                raise SystemExit(f"Missing Lake target {name}")
            lake += "\n" + block
    if not args.check_lean:
        lakefile.write_text(lake.rstrip() + "\n", encoding="utf-8")
    print(f"Generated {len(list(stages))} bounded Phi-10 stages")


if __name__ == "__main__":
    main()
