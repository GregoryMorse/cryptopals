import SchoofPsi13ClassicalDifference

/-! Identify the independently checked source recurrence with the classical
    eighth and thirteenth division polynomials on the published curve. -/
namespace Cryptopals.SchoofPsi13ClassicalFinal

set_option maxHeartbeats 1000000

open Cryptopals.SchoofPsi13ClassicalData
open Cryptopals.SchoofPsi7PublishedBase
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi7Published
open Cryptopals.SchoofPsi11ClassicalFinal
open Cryptopals.SchoofPsi11Classical
open Cryptopals.SchoofPsi11ElevenData
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem eight_left_represents :
    denote eightLeft = W.Ψ₃ ^ 2 * W.preΨ (6 : ℤ) := by
  have h := congrArg denote Cryptopals.SchoofPsi13ClassicalStep0.eightLeft_step
  rw [denote_mul, psi3_square_represents, psi6,
    published_psi6_represents_classical] at h
  exact h.symm

theorem eight_inner_represents :
    denote eightInner = W.Ψ₃ ^ 2 * W.preΨ (6 : ℤ) -
      W.preΨ (5 : ℤ) ^ 2 := by
  have h := sourceIntegerDifference_correct field eightLeft psi5Square
  change denote (sourceIntegerDifference field eightLeft psi5Square) =
    denote eightLeft - denote psi5Square at h
  rw [Cryptopals.SchoofPsi13ClassicalStep1.eightInner_step,
    eight_left_represents, psi5_square_represents] at h
  exact h

theorem published_psi8_represents_classical :
    denote psi8 = W.preΨ (8 : ℤ) := by
  have h := congrArg denote Cryptopals.SchoofPsi13ClassicalStep2.psi8_step
  rw [denote_mul, psi4_represents, eight_inner_represents] at h
  have classical := shortCurve_prePsi_even_host
    (-95051 : ZMod field) (11279326 : ZMod field) 4
  have formula : W.preΨ (8 : ℤ) =
      W.preΨ₄ * (W.Ψ₃ ^ 2 * W.preΨ (6 : ℤ) -
        W.preΨ (5 : ℤ) ^ 2) := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      WeierstrassCurve.preΨ_two, WeierstrassCurve.preΨ_three,
      WeierstrassCurve.preΨ_four, _root_.one_mul] using classical
  exact h.symm.trans formula.symm

theorem thirteen_inner_represents :
    denote thirteenInner = W.preΨ (6 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 := by
  have h := congrArg denote
    Cryptopals.SchoofPsi13ClassicalStep3.thirteenInner_step
  rw [denote_mul, psi6_cube_represents,
    psi2_square_represents] at h
  exact h.symm

theorem thirteen_left_represents :
    denote thirteenLeft = W.preΨ (8 : ℤ) *
      (W.preΨ (6 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2) := by
  have h := congrArg denote
    Cryptopals.SchoofPsi13ClassicalStep4.thirteenLeft_step
  rw [denote_mul, published_psi8_represents_classical,
    thirteen_inner_represents] at h
  exact h.symm

theorem psi7_square_represents :
    denote psi7Square = W.preΨ (7 : ℤ) ^ 2 := by
  have h := congrArg denote
    Cryptopals.SchoofPsi13ClassicalStep5.psi7Square_step
  rw [denote_mul, psi7, published_psi7_represents_classical] at h
  simpa [pow_two, W] using h.symm

theorem psi7_cube_represents :
    denote psi7Cube = W.preΨ (7 : ℤ) ^ 3 := by
  have h := congrArg denote
    Cryptopals.SchoofPsi13ClassicalStep6.psi7Cube_step
  rw [denote_mul, psi7_square_represents, psi7,
    published_psi7_represents_classical] at h
  simpa [pow_succ, W] using h.symm

theorem thirteen_right_represents :
    denote thirteenRight = W.preΨ (5 : ℤ) * W.preΨ (7 : ℤ) ^ 3 := by
  have h := congrArg denote
    Cryptopals.SchoofPsi13ClassicalStep7.thirteenRight_step
  rw [denote_mul, psi5_represents, psi7_cube_represents] at h
  exact h.symm

theorem published_psi13_represents_classical :
    denote Cryptopals.SchoofPsi13PublishedData.coefficients =
      W.preΨ (13 : ℤ) := by
  have h := sourceIntegerDifference_correct field thirteenLeft thirteenRight
  change denote (sourceIntegerDifference field thirteenLeft thirteenRight) =
    denote thirteenLeft - denote thirteenRight at h
  rw [Cryptopals.SchoofPsi13ClassicalDifference.thirteen_difference,
    thirteen_left_represents, thirteen_right_represents] at h
  have classical := shortCurve_prePsi_odd_host
    (-95051 : ZMod field) (11279326 : ZMod field) 6
  have formula : W.preΨ (13 : ℤ) =
      W.preΨ (8 : ℤ) * W.preΨ (6 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 -
        W.preΨ (5 : ℤ) * W.preΨ (7 : ℤ) ^ 3 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      show Even (6 : ℤ) by decide,
      ↓reduceIte, _root_.mul_one, _root_.one_mul,
      shortCurve_psi2Squared] using classical
  calc
    _ = W.preΨ (8 : ℤ) * (W.preΨ (6 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2) -
      W.preΨ (5 : ℤ) * W.preΨ (7 : ℤ) ^ 3 := h
    _ = W.preΨ (13 : ℤ) := by rw [formula]; ring

end Cryptopals.SchoofPsi13ClassicalFinal
