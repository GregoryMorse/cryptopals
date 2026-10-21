import SchoofPsi17ClassicalStep16

/-! Interpret the checked Ψ₉, Ψ₁₀ and Ψ₁₇ source coefficients as the
    classical division polynomials on the published curve. -/
namespace Cryptopals.SchoofPsi17ClassicalFinal

set_option maxHeartbeats 1000000

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase
open Cryptopals.SchoofPsi7Published
open Cryptopals.SchoofPsi11Classical
open Cryptopals.SchoofPsi11ClassicalFinal
open Cryptopals.SchoofPsi13ClassicalFinal
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

private theorem source_difference (left right : List Int) :
    denote (sourceIntegerDifference field left right) =
      denote left - denote right := by
  exact sourceIntegerDifference_correct field left right

theorem nine_left_core_represents :
    denote nineLeftCore = W.preΨ (6 : ℤ) * W.preΨ₄ ^ 3 := by
  have h := congrArg denote Cryptopals.SchoofPsi17ClassicalStep0.checked
  rw [denote_mul, psi6, psi4Cube,
    published_psi6_represents_classical,
    psi4_cube_represents] at h
  exact h.symm

theorem nine_left_represents :
    denote nineLeft = W.preΨ (6 : ℤ) * W.preΨ₄ ^ 3 * W.Ψ₂Sq ^ 2 := by
  have h := congrArg denote Cryptopals.SchoofPsi17ClassicalStep1.checked
  rw [denote_mul, nine_left_core_represents, psi2Square,
    psi2_square_represents] at h
  exact h.symm

theorem nine_right_represents :
    denote nineRight = W.Ψ₃ * W.preΨ (5 : ℤ) ^ 3 := by
  have h := congrArg denote Cryptopals.SchoofPsi17ClassicalStep2.checked
  rw [denote_mul, psi3, psi5Cube, psi3_represents,
    psi5_cube_represents] at h
  exact h.symm

theorem psi9_represents : denote psi9 = W.preΨ (9 : ℤ) := by
  have h := source_difference nineLeft nineRight
  rw [Cryptopals.SchoofPsi17ClassicalStep3.checked,
    nine_left_represents, nine_right_represents] at h
  have classical := shortCurve_prePsi_odd_host
    (-95051 : ZMod field) (11279326 : ZMod field) 4
  have formula : W.preΨ (9 : ℤ) =
      W.preΨ (6 : ℤ) * W.preΨ₄ ^ 3 * W.Ψ₂Sq ^ 2 -
        W.Ψ₃ * W.preΨ (5 : ℤ) ^ 3 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four,
      show Even (4 : ℤ) by decide, ↓reduceIte,
      _root_.one_mul, _root_.mul_one,
      shortCurve_psi2Squared] using classical
  exact h.trans formula.symm

theorem ten_left_core_represents :
    denote tenLeftCore = W.preΨ₄ ^ 2 * W.preΨ (5 : ℤ) := by
  have h := congrArg denote Cryptopals.SchoofPsi17ClassicalStep4.checked
  rw [denote_mul, psi4Square, psi5,
    psi4_square_represents,
    psi5_represents] at h
  exact h.symm

theorem ten_left_represents :
    denote tenLeft = W.preΨ₄ ^ 2 * W.preΨ (5 : ℤ) *
      W.preΨ (7 : ℤ) := by
  have h := congrArg denote Cryptopals.SchoofPsi17ClassicalStep5.checked
  rw [denote_mul, ten_left_core_represents, psi7,
    published_psi7_represents_classical] at h
  exact h.symm

theorem ten_right_core_represents :
    denote tenRightCore = W.Ψ₃ * W.preΨ (5 : ℤ) := by
  have h := congrArg denote Cryptopals.SchoofPsi17ClassicalStep6.checked
  rw [denote_mul, psi3, psi5, psi3_represents, psi5_represents] at h
  exact h.symm

theorem ten_right_represents :
    denote tenRight = W.Ψ₃ * W.preΨ (5 : ℤ) *
      W.preΨ (6 : ℤ) ^ 2 := by
  have h := congrArg denote Cryptopals.SchoofPsi17ClassicalStep7.checked
  rw [denote_mul, ten_right_core_represents, psi6Square,
    psi6_square_represents] at h
  exact h.symm

theorem psi10_represents : denote psi10 = W.preΨ (10 : ℤ) := by
  have h := source_difference tenLeft tenRight
  rw [Cryptopals.SchoofPsi17ClassicalStep8.checked,
    ten_left_represents, ten_right_represents] at h
  have classical := shortCurve_prePsi_even_host
    (-95051 : ZMod field) (11279326 : ZMod field) 5
  have formula : W.preΨ (10 : ℤ) =
      W.preΨ₄ ^ 2 * W.preΨ (5 : ℤ) * W.preΨ (7 : ℤ) -
        W.Ψ₃ * W.preΨ (5 : ℤ) * W.preΨ (6 : ℤ) ^ 2 := by
    have intermediate : W.preΨ (10 : ℤ) =
        W.preΨ (5 : ℤ) * (W.preΨ₄ ^ 2 * W.preΨ (7 : ℤ) -
          W.Ψ₃ * W.preΨ (6 : ℤ) ^ 2) := by
      simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
        WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four] using classical
    rw [intermediate]
    ring
  exact h.trans formula.symm

theorem eight_square_represents :
    denote eightSquare = W.preΨ (8 : ℤ) ^ 2 := by
  have h := congrArg denote Cryptopals.SchoofPsi17ClassicalStep9.checked
  rw [denote_mul, psi8, published_psi8_represents_classical] at h
  simpa [pow_two] using h.symm

theorem eight_cube_represents :
    denote eightCube = W.preΨ (8 : ℤ) ^ 3 := by
  rw [Cryptopals.SchoofPsi17ClassicalStep10.checked,
    eight_square_represents, psi8, published_psi8_represents_classical]
  ring

theorem seventeen_left_core_represents :
    denote seventeenLeftCore = W.preΨ (10 : ℤ) *
      W.preΨ (8 : ℤ) ^ 3 := by
  rw [Cryptopals.SchoofPsi17ClassicalStep11.checked,
    psi10_represents, eight_cube_represents]

theorem seventeen_left_represents :
    denote seventeenLeft = W.preΨ (10 : ℤ) *
      W.preΨ (8 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 := by
  rw [Cryptopals.SchoofPsi17ClassicalStep12.checked,
    seventeen_left_core_represents, psi2Square,
    psi2_square_represents]

theorem nine_square_represents :
    denote nineSquare = W.preΨ (9 : ℤ) ^ 2 := by
  rw [Cryptopals.SchoofPsi17ClassicalStep13.checked,
    psi9_represents]
  ring

theorem nine_cube_represents :
    denote nineCube = W.preΨ (9 : ℤ) ^ 3 := by
  rw [Cryptopals.SchoofPsi17ClassicalStep14.checked,
    nine_square_represents, psi9_represents]
  ring

theorem seventeen_right_represents :
    denote seventeenRight = W.preΨ (7 : ℤ) *
      W.preΨ (9 : ℤ) ^ 3 := by
  rw [Cryptopals.SchoofPsi17ClassicalStep15.checked,
    psi7, published_psi7_represents_classical, nine_cube_represents]

theorem published_psi17_represents_classical :
    denote psi17 = W.preΨ (17 : ℤ) := by
  rw [Cryptopals.SchoofPsi17ClassicalStep16.checked,
    seventeen_left_represents, seventeen_right_represents]
  have classical := shortCurve_prePsi_odd_host
    (-95051 : ZMod field) (11279326 : ZMod field) 8
  have formula : W.preΨ (17 : ℤ) =
      W.preΨ (10 : ℤ) * W.preΨ (8 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 -
        W.preΨ (7 : ℤ) * W.preΨ (9 : ℤ) ^ 3 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      show Even (8 : ℤ) by decide, ↓reduceIte,
      _root_.one_mul, _root_.mul_one,
      shortCurve_psi2Squared] using classical
  exact formula.symm

end Cryptopals.SchoofPsi17ClassicalFinal
