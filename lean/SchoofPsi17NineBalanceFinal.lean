import SchoofPsi17NineProductsFinal
import SchoofPsi17NineBalanceShift
import SchoofPsi17NineBalanceSum

/-! The reduced degree-144 ninth-point X identity. Its two products and
    final sum are independently checked by Lean. -/
namespace Cryptopals.SchoofPsi17NineBalanceFinal

open Cryptopals.SchoofPsi17NineBalanceData (shiftedFactor)
open Cryptopals.SchoofPsi17NineProductsData (qSquare factorProduct)
open Cryptopals.SchoofPsi17ClassicalData (seventeenLeft seventeenRight nineSquare)
open Cryptopals.SchoofPsi17NineRData (quotient)
open Cryptopals.SchoofPsi17EightXData (psi8SqPsi2)
open Cryptopals.SchoofPsi7PublishedBase (denote denote_add denote_mul)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem balance_polynomial :
    denote qSquare + denote seventeenLeft + denote seventeenRight =
      3 * X * denote factorProduct := by
  have sum := congrArg denote Cryptopals.SchoofPsi17NineBalanceSum.checked
  rw [denote_add, denote_add] at sum
  have shift := congrArg denote Cryptopals.SchoofPsi17NineBalanceShift.checked
  rw [denote_mul] at shift
  have threeX : denote [0, 3] = (3 : Polynomial (ZMod field)) * X := by
    simp [denote, castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty, Polynomial.C_ofNat]
    ring
  rw [threeX] at shift
  exact sum.trans shift.symm

theorem ninth_x_reduced_polynomial :
    denote quotient * denote quotient +
      denote seventeenLeft + denote seventeenRight =
        3 * X * denote psi8SqPsi2 * denote nineSquare := by
  have h := balance_polynomial
  rw [← Cryptopals.SchoofPsi17NineProductsFinal.q_product,
    ← Cryptopals.SchoofPsi17NineProductsFinal.factor_product] at h
  change denote quotient * denote quotient +
    denote seventeenLeft + denote seventeenRight =
      3 * X * (denote psi8SqPsi2 * denote nineSquare) at h
  calc
    denote quotient * denote quotient +
        denote seventeenLeft + denote seventeenRight =
      3 * X * (denote psi8SqPsi2 * denote nineSquare) := h
    _ = 3 * X * denote psi8SqPsi2 * denote nineSquare := by ring

end Cryptopals.SchoofPsi17NineBalanceFinal
