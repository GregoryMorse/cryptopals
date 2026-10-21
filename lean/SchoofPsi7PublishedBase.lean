import SchoofPsi7PublishedRecurrenceData

namespace Cryptopals.SchoofPsi7PublishedBase

open Cryptopals.SchoofPsi7PublishedData
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofTorsionRing
open Polynomial

noncomputable def denote (values : List ℤ) : Polynomial (ZMod field) :=
  fromCoefficients
    (Cryptopals.SchoofIntBridge.castCoefficients field values)

theorem denote_mul (left right : List ℤ) :
    denote (Cryptopals.SchoofIntBridge.multiplyIntegerLoops field
      left right) = denote left * denote right := by
  exact Cryptopals.SchoofIntBridge.multiplyIntegerLoops_correct
    field left right

theorem denote_add (left right : List ℤ) :
    denote (Cryptopals.SchoofIntBridge.sourceIntegerAdd field
      left right) = denote left + denote right := by
  exact Cryptopals.SchoofIntBridge.sourceIntegerAdd_correct
    field left right

theorem denote_neg (values : List ℤ) :
    denote (Cryptopals.SchoofIntBridge.sourceIntegerNeg field
      values) = -denote values := by
  exact Cryptopals.SchoofIntBridge.sourceIntegerNeg_correct
    field values

theorem psi2_represents :
    denote psi2 =
      (shortCurve (-95051 : ZMod field)
        (11279326 : ZMod field)).Ψ₂Sq := by
  rw [shortCurve_psi2Squared]
  simp [denote, psi2, Cryptopals.SchoofIntBridge.castCoefficients,
    fromCoefficients_cons, fromCoefficients_empty, cubic]
  simp only [Polynomial.C_ofNat] at *
  ring

theorem psi3_represents :
    denote psi3 =
      (shortCurve (-95051 : ZMod field)
        (11279326 : ZMod field)).Ψ₃ := by
  rw [← hostPsi3_eq_classical]
  simp [denote, psi3, Cryptopals.SchoofIntBridge.castCoefficients,
    fromCoefficients_cons, fromCoefficients_empty, hostPsi3]
  simp only [Polynomial.C_ofNat] at *
  ring

theorem psi4_represents :
    denote psi4 =
      (shortCurve (-95051 : ZMod field)
        (11279326 : ZMod field)).preΨ₄ := by
  rw [← hostPsi4Core_eq_classical]
  simp [denote, psi4, Cryptopals.SchoofIntBridge.castCoefficients,
    fromCoefficients_cons, fromCoefficients_empty, hostPsi4Core]
  simp only [Polynomial.C_ofNat] at *
  ring

end Cryptopals.SchoofPsi7PublishedBase
