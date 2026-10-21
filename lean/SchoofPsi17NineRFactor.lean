import SchoofPsi17NineREightProduct
import SchoofPsi17NineRSevenFinal
import SchoofPsi17NineRBalance

/-! The degree-96 slope numerator has an exact Ψ₇ factor after clearing
    the harmless factor 2. All source products are checked by Lean. -/
namespace Cryptopals.SchoofPsi17NineRFactor

open Cryptopals.SchoofPsi17NineRData
open Cryptopals.SchoofPsi17EightYData (sourceY8)
open Cryptopals.SchoofPsi17ClassicalData (eightCube)
open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi2Square)
open Cryptopals.SchoofPsi7PublishedBase (denote denote_add denote_mul)
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem eight_product_represents :
    denote eightProduct = denote eightCube * denote psi2Square := by
  rw [← Cryptopals.SchoofPsi17NineREightProduct.checked, denote_mul]

theorem seven_product_represents :
    denote sevenProduct =
      denote Cryptopals.SchoofPsi7PublishedData.coefficients *
        denote quotient := by
  exact Cryptopals.SchoofPsi17NineRSevenFinal.checked.symm

theorem slope_factor_polynomial :
    (2 : Polynomial (ZMod field)) * denote sourceY8 -
      denote eightCube * denote psi2Square =
    2 * denote Cryptopals.SchoofPsi7PublishedData.coefficients *
      denote quotient := by
  have h := congrArg denote Cryptopals.SchoofPsi17NineRBalance.checked
  have diff : denote (sourceIntegerDifference field
      (sourceIntegerAdd field sourceY8 sourceY8) eightProduct) =
      denote (sourceIntegerAdd field sourceY8 sourceY8) -
        denote eightProduct :=
    sourceIntegerDifference_correct field _ _
  rw [diff, denote_add, denote_add,
    eight_product_represents, seven_product_represents] at h
  convert h using 1 <;> ring

end Cryptopals.SchoofPsi17NineRFactor
