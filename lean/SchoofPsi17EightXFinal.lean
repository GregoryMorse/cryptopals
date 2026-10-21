import SchoofPsi17EightXStep0
import SchoofPsi17EightXStep1
import SchoofPsi17EightXStep2
import SchoofPsi17EightXStep3
import SchoofPsi17EightXStep4
import SchoofPsi17EightXStep5
import SchoofPsi17EightXStep6
import SchoofPsi17EightXStep7
import SchoofPsi17EightXStep8
import SchoofPsi17EightXStep9
import SchoofPsi17EightXStep10
import SchoofPsi17EightXStep11
import SchoofPsi17EightXStep12
import SchoofPsi17EightXStep13
import SchoofPsi17EightXStep14
import SchoofPsi17EightXStep15

/-! Independently checked unreduced 8P X and classical Φ₈ assemblies. -/
namespace Cryptopals.SchoofPsi17EightXFinal

open Cryptopals.SchoofPsi17EightXData
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi7PublishedBase (denote denote_mul denote_add)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

private theorem mul_meaning {a b c : List Int}
    (h : multiplyIntegerLoops field a b = c) :
    denote c = denote a * denote b := by
  rw [← h, denote_mul]

private theorem add_meaning {a b c : List Int}
    (h : sourceIntegerAdd field a b = c) :
    denote c = denote a + denote b := by
  rw [← h, denote_add]

private theorem sub_meaning {a b c : List Int}
    (h : sourceIntegerDifference field a b = c) :
    denote c = denote a - denote b := by
  rw [← h]
  exact sourceIntegerDifference_correct field a b

private theorem small_constants :
    denote [3] = (3 : Polynomial (ZMod field)) ∧
    denote [8] = (8 : Polynomial (ZMod field)) ∧
    denote [-95051] = C (-95051 : ZMod field) ∧
    denote [0, 1] = (X : Polynomial (ZMod field)) := by
  simp [denote, castCoefficients, fromCoefficients_cons,
    fromCoefficients_empty, Polynomial.C_ofNat]

theorem source_phi8_represents :
    denote sourcePhi8 =
      (3 * (denote four.x.constant) ^ 2 +
          C (-95051 : ZMod field) *
            (denote psi4Square * denote psi2) ^ 2) ^ 2 -
        8 * denote four.x.constant *
          (denote four.y.constant) ^ 2 := by
  have s0 := mul_meaning Cryptopals.SchoofPsi17EightXStep0.checked
  have s1 := mul_meaning Cryptopals.SchoofPsi17EightXStep1.checked
  have s2 := mul_meaning Cryptopals.SchoofPsi17EightXStep2.checked
  have s3 := mul_meaning Cryptopals.SchoofPsi17EightXStep3.checked
  have s4 := mul_meaning Cryptopals.SchoofPsi17EightXStep4.checked
  have s5 := add_meaning Cryptopals.SchoofPsi17EightXStep5.checked
  have s6 := mul_meaning Cryptopals.SchoofPsi17EightXStep6.checked
  have s7 := mul_meaning Cryptopals.SchoofPsi17EightXStep7.checked
  have s8 := mul_meaning Cryptopals.SchoofPsi17EightXStep8.checked
  have s9 := mul_meaning Cryptopals.SchoofPsi17EightXStep9.checked
  have s10 := sub_meaning Cryptopals.SchoofPsi17EightXStep10.checked
  rcases small_constants with ⟨three, eight, a, _⟩
  rw [s10, s6, s9, s5, s3, s4, s1, s0, s2, s8, s7,
    three, eight, a]
  ring

theorem classical_phi8_represents :
    denote classicalPhi8 = W.Φ (8 : ℤ) := by
  have s11 := mul_meaning Cryptopals.SchoofPsi17EightXStep11.checked
  have s12 := mul_meaning Cryptopals.SchoofPsi17EightXStep12.checked
  have s13 := mul_meaning Cryptopals.SchoofPsi17EightXStep13.checked
  have s14 := mul_meaning Cryptopals.SchoofPsi17EightXStep14.checked
  have s15 := sub_meaning Cryptopals.SchoofPsi17EightXStep15.checked
  rcases small_constants with ⟨_, _, _, xRepresents⟩
  rw [s15, s13, s14, s12, s11, xRepresents,
    Cryptopals.SchoofPsi13ClassicalFinal.published_psi8_represents_classical,
    Cryptopals.SchoofPsi7PublishedBase.psi2_represents,
    Cryptopals.SchoofPsi17ClassicalFinal.psi9_represents,
    Cryptopals.SchoofPsi7Published.published_psi7_represents_classical]
  simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
    Int.reduceAdd, Int.reduceSub,
    show Even (8 : ℤ) by decide, ↓reduceIte,
    _root_.mul_one]
  ring

theorem source_phi8_eq_classical : sourcePhi8 = classicalPhi8 := by
  decide +kernel

theorem eighth_x_polynomial :
    (3 * (denote four.x.constant) ^ 2 +
        C (-95051 : ZMod field) *
          (denote psi4Square * denote psi2) ^ 2) ^ 2 -
      8 * denote four.x.constant *
        (denote four.y.constant) ^ 2 =
      W.Φ (8 : ℤ) := by
  rw [← source_phi8_represents,
    source_phi8_eq_classical, classical_phi8_represents]

end Cryptopals.SchoofPsi17EightXFinal
