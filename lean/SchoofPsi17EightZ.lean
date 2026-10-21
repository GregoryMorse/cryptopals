import SchoofPsi13RawSource
import SchoofPsi13ClassicalFinal
import SchoofPsi13JacobianMeaning
import SchoofPsi17LowerRoot

/-! The unreduced 4P→8P doubling has Z = 2y Ψ₈(x). -/
namespace Cryptopals.SchoofPsi17EightZ

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofPsi7PublishedBase (denote denote_add)
open Cryptopals.SchoofTorsionRing

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem source_eighth_z :
    (sourceDouble curveA four).z =
      ⟨[], sourceIntegerAdd field
        Cryptopals.SchoofPsi13ClassicalData.psi8
        Cryptopals.SchoofPsi13ClassicalData.psi8⟩ := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

theorem source_eighth_z_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :
    (Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y
      (sourceDouble curveA four)).z =
      (2 : K) * (W.preΨ (8 : ℤ)).eval₂ hom x * y := by
  rw [Cryptopals.SchoofPsi13JacobianMeaning.denotePoint,
    source_eighth_z]
  simp only [Cryptopals.SchoofPsi13JacobianMeaning.denotePair,
    Cryptopals.SchoofIntegerCertificate.integerPairAt]
  change (denote ([] : List Int)).eval₂ hom x +
    (denote (sourceIntegerAdd field
      Cryptopals.SchoofPsi13ClassicalData.psi8
      Cryptopals.SchoofPsi13ClassicalData.psi8)).eval₂ hom x * y = _
  have h : denote (sourceIntegerAdd field
      Cryptopals.SchoofPsi13ClassicalData.psi8
      Cryptopals.SchoofPsi13ClassicalData.psi8) =
      (2 : Polynomial (ZMod field)) * W.preΨ (8 : ℤ) := by
    rw [denote_add,
      Cryptopals.SchoofPsi13ClassicalFinal.published_psi8_represents_classical]
    ring
  rw [h]
  simp only [Polynomial.eval₂_mul, Polynomial.eval₂_ofNat]
  simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]

theorem source_eighth_finite_at_root
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : (W.preΨ (17 : ℤ)).eval₂ hom x = 0)
    (twoNonzero : (2 : K) ≠ 0)
    (yNonzero : y ≠ 0) :
    (Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y
      (sourceDouble curveA four)).z ≠ 0 := by
  have eightNonzero :=
    (Cryptopals.SchoofPsi17LowerRoot.lower_factors_nonzero_at_root
      hom x root).1
  rw [source_eighth_z_at_curve]
  exact mul_ne_zero (mul_ne_zero twoNonzero eightNonzero) yNonzero

end Cryptopals.SchoofPsi17EightZ
