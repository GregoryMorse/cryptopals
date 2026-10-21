import SchoofPsi17EightXFinal

/-! Reuse the checked fourth-to-eighth source intermediates for the
    as-yet-unreduced Y8 coordinate. -/
namespace Cryptopals.SchoofPsi17EightYAlgebra

open Cryptopals.SchoofPsi17EightXData
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi2 psi4Square)
open Cryptopals.SchoofPsi7PublishedBase (denote denote_mul denote_add)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem y4_square_represents :
    denote y4Sq = (denote four.y.constant) ^ 2 := by
  have h := congrArg denote Cryptopals.SchoofPsi17EightXStep7.checked
  rw [denote_mul] at h
  simpa only [pow_two] using h.symm

theorem x4_y4_square_represents :
    denote x4Y4Sq =
      denote four.x.constant * (denote four.y.constant) ^ 2 := by
  have h := congrArg denote Cryptopals.SchoofPsi17EightXStep8.checked
  rw [denote_mul, y4_square_represents] at h
  exact h.symm

theorem m_represents :
    denote m =
      3 * (denote four.x.constant) ^ 2 +
        C (-95051 : ZMod field) *
          (denote psi4Square * denote psi2) ^ 2 := by
  have s0 := congrArg denote Cryptopals.SchoofPsi17EightXStep0.checked
  have s1 := congrArg denote Cryptopals.SchoofPsi17EightXStep1.checked
  have s2 := congrArg denote Cryptopals.SchoofPsi17EightXStep2.checked
  have s3 := congrArg denote Cryptopals.SchoofPsi17EightXStep3.checked
  have s4 := congrArg denote Cryptopals.SchoofPsi17EightXStep4.checked
  have s5 := congrArg denote Cryptopals.SchoofPsi17EightXStep5.checked
  rw [denote_mul] at s0 s1 s2 s3 s4
  rw [denote_add] at s5
  have three : denote [3] = (3 : Polynomial (ZMod field)) := by
    simp [denote, castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty, Polynomial.C_ofNat]
  have a : denote [-95051] = C (-95051 : ZMod field) := by
    simp [denote, castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty]
  rw [s5.symm, s3.symm, s4.symm, s2.symm, s1.symm, s0.symm,
    three, a]
  ring

end Cryptopals.SchoofPsi17EightYAlgebra
