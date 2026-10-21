import SchoofPsi17EightZ
import SchoofPsi7Published

/-! Identify the unreduced 4P Jacobian X/Y arrays with the classical
    fourth and eighth division-polynomial expressions. -/
namespace Cryptopals.SchoofPsi17FourClassical

open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi13ClassicalData (eightInner)
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi7PublishedBase (denote denote_mul denote_add)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

private def xPsi4SqPsi2 : List Int :=
  multiplyIntegerLoops field
    (multiplyIntegerLoops field [0, 1] psi4Square) psi2

private def psi5Psi3 : List Int :=
  multiplyIntegerLoops field psi5 psi3

theorem fourth_x_coefficients :
    four.x.constant =
      sourceIntegerDifference field xPsi4SqPsi2 psi5Psi3 := by
  decide +kernel

theorem fourth_y_double_coefficients :
    sourceIntegerAdd field four.y.constant four.y.constant =
      eightInner := by
  decide +kernel

theorem fourth_x_represents :
    denote four.x.constant = W.Φ (4 : ℤ) := by
  have h := sourceIntegerDifference_correct field xPsi4SqPsi2 psi5Psi3
  change denote (sourceIntegerDifference field xPsi4SqPsi2 psi5Psi3) =
    denote xPsi4SqPsi2 - denote psi5Psi3 at h
  rw [← fourth_x_coefficients] at h
  unfold xPsi4SqPsi2 psi5Psi3 at h
  rw [denote_mul, denote_mul, denote_mul,
    Cryptopals.SchoofPsi7Published.psi4_square_represents,
    Cryptopals.SchoofPsi7PublishedBase.psi2_represents,
    Cryptopals.SchoofPsi7Published.psi5_represents,
    Cryptopals.SchoofPsi7PublishedBase.psi3_represents] at h
  have xRepresents : denote [0, 1] = (X : Polynomial (ZMod field)) := by
    simp [denote, castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty]
  rw [xRepresents] at h
  calc
    denote four.x.constant =
        X * W.preΨ₄ ^ 2 * W.Ψ₂Sq -
          W.preΨ (5 : ℤ) * W.Ψ₃ := h
    _ = W.Φ (4 : ℤ) := by
      simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
        Int.reduceAdd, Int.reduceSub,
        show Even (4 : ℤ) by decide, ↓reduceIte,
        WeierstrassCurve.preΨ_four,
        WeierstrassCurve.preΨ_three, _root_.mul_one]
      ring

theorem fourth_y_represents :
    (2 : Polynomial (ZMod field)) * denote four.y.constant =
      W.Ψ₃ ^ 2 * W.preΨ (6 : ℤ) -
        W.preΨ (5 : ℤ) ^ 2 := by
  have h := congrArg denote fourth_y_double_coefficients
  rw [denote_add,
    Cryptopals.SchoofPsi13ClassicalFinal.eight_inner_represents] at h
  calc
    (2 : Polynomial (ZMod field)) * denote four.y.constant =
        denote four.y.constant + denote four.y.constant := by ring
    _ = _ := h

end Cryptopals.SchoofPsi17FourClassical
