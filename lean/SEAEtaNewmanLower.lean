import SEAEtaGamma0Character
import Mathlib.Tactic

/-! The lower unipotent transformation in the elementary Newman proof,
derived from the source's exact Fricke inversion and translation identities.
This does not by itself generate all of `Γ₀(ell)`. -/
namespace Cryptopals.SEAEtaNewmanLower

open Complex ModularForm UpperHalfPlane
open scoped MatrixGroups

noncomputable def fricke (ell : ℕ) (z : ℂ) : ℂ :=
  -1 / ((ell : ℂ) * z)

theorem fricke_upper (ell : ℕ) (positive : 0 < ell)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    fricke ell z ∈ upperHalfPlaneSet := by
  exact SEAEtaFricke.inverted_upper _
    (SEAEtaFricke.scaled_upper z ell positive upper)

theorem fricke_sub_one_upper (ell : ℕ) (positive : 0 < ell)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    fricke ell z - 1 ∈ upperHalfPlaneSet := by
  have h := fricke_upper ell positive z upper
  simpa [Complex.sub_im] using h

theorem fricke_twice_shift (ell : ℕ) (positive : 0 < ell)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    fricke ell (fricke ell z - 1) = z / (1 + (ell : ℂ) * z) := by
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (Nat.ne_of_gt positive)
  have zNonzero : z ≠ 0 := by
    intro hz
    subst z
    simp at upper
  have scaledUpper := SEAEtaFricke.scaled_upper z ell positive upper
  have denomNonzero : (1 : ℂ) + ell * z ≠ 0 := by
    intro hz
    have imaginary : 0 < ((ell : ℂ) * z).im := scaledUpper
    have : ((ell : ℂ) * z).im = 0 := by
      have := congrArg Complex.im hz
      simpa [Complex.add_im] using this
    exact (ne_of_gt imaginary) this
  have minusDenNonzero : (-1 : ℂ) - ell * z ≠ 0 := by
    have eq : (-1 : ℂ) - ell * z = -(1 + ell * z) := by ring
    rw [eq]
    exact neg_ne_zero.mpr denomNonzero
  unfold fricke
  field_simp [ellNonzero, zNonzero, denomNonzero, minusDenNonzero]
  ring

/-- Fricke inversion, a negative unit translation, and Fricke inversion
again produce the lower-unipotent fractional-linear transformation. -/
theorem source_lower_fraction (ell : ℕ) (positive : 0 < ell)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    SEAEtaFricke.analyticEtaQuotient
        (z / (1 + (ell : ℂ) * z)) ell (SEAEtaParameters.sourceS ell) =
      SEAEtaFricke.analyticEtaQuotient z ell
        (SEAEtaParameters.sourceS ell) := by
  let w := fricke ell z
  have upperW : w ∈ upperHalfPlaneSet := fricke_upper ell positive z upper
  have upperWSub : w - 1 ∈ upperHalfPlaneSet :=
    fricke_sub_one_upper ell positive z upper
  have shifted : SEAEtaFricke.analyticEtaQuotient (w - 1) ell
      (SEAEtaParameters.sourceS ell) =
      SEAEtaFricke.analyticEtaQuotient w ell
        (SEAEtaParameters.sourceS ell) := by
    simpa using (SEAEtaTranslation.analytic_eta_quotient_T
      (w - 1) ell positive).symm
  have frickeW : SEAEtaFricke.analyticEtaQuotient (fricke ell (w - 1)) ell
      (SEAEtaParameters.sourceS ell) =
      (ell : ℂ)^(SEAEtaParameters.sourceS ell) /
        SEAEtaFricke.analyticEtaQuotient (w - 1) ell
          (SEAEtaParameters.sourceS ell) :=
    SEAEtaFricke.analytic_eta_quotient_fricke
      (w - 1) ell (SEAEtaParameters.sourceS ell) positive upperWSub
  have frickeZ : SEAEtaFricke.analyticEtaQuotient w ell
      (SEAEtaParameters.sourceS ell) =
      (ell : ℂ)^(SEAEtaParameters.sourceS ell) /
        SEAEtaFricke.analyticEtaQuotient z ell
          (SEAEtaParameters.sourceS ell) :=
    SEAEtaFricke.analytic_eta_quotient_fricke
      z ell (SEAEtaParameters.sourceS ell) positive upper
  have ellNonzero : (ell : ℂ)^(SEAEtaParameters.sourceS ell) ≠ 0 := by
    exact pow_ne_zero _ (by exact_mod_cast (Nat.ne_of_gt positive))
  have quotientNonzero : SEAEtaFricke.analyticEtaQuotient z ell
      (SEAEtaParameters.sourceS ell) ≠ 0 :=
    SEAEtaHolomorphic.quotient_nonzero ⟨z, upper⟩ ell
      (SEAEtaParameters.sourceS ell) positive
  calc
    SEAEtaFricke.analyticEtaQuotient
        (z / (1 + (ell : ℂ) * z)) ell (SEAEtaParameters.sourceS ell) =
      SEAEtaFricke.analyticEtaQuotient (fricke ell (w - 1)) ell
        (SEAEtaParameters.sourceS ell) := by
          rw [fricke_twice_shift ell positive z upper]
    _ = (ell : ℂ)^(SEAEtaParameters.sourceS ell) /
        SEAEtaFricke.analyticEtaQuotient (w - 1) ell
          (SEAEtaParameters.sourceS ell) := frickeW
    _ = (ell : ℂ)^(SEAEtaParameters.sourceS ell) /
        SEAEtaFricke.analyticEtaQuotient w ell
          (SEAEtaParameters.sourceS ell) := by rw [shifted]
    _ = (ell : ℂ)^(SEAEtaParameters.sourceS ell) /
        ((ell : ℂ)^(SEAEtaParameters.sourceS ell) /
          SEAEtaFricke.analyticEtaQuotient z ell
            (SEAEtaParameters.sourceS ell)) := by rw [frickeZ]
    _ = SEAEtaFricke.analyticEtaQuotient z ell
          (SEAEtaParameters.sourceS ell) := by
      field_simp [ellNonzero, quotientNonzero]

/-- The level-`ell` lower unipotent `[[1,0],[ell,1]]`. -/
def lowerUnipotent (ell : ℕ) : SL(2, ℤ) := by
  let U : Matrix (Fin 2) (Fin 2) ℤ := Matrix.of fun i j =>
    if i = 0 then (if j = 0 then 1 else 0)
    else (if j = 0 then ell else 1)
  have detU : U.det = 1 := by
    simp [Matrix.det_fin_two, U, Matrix.of_apply]
  exact ⟨U, detU⟩

theorem lower_mem_gamma0 (ell : ℕ) :
    lowerUnipotent ell ∈ CongruenceSubgroup.Gamma0 ell := by
  apply CongruenceSubgroup.Gamma0_mem.mpr
  simp [lowerUnipotent, Matrix.of_apply]

theorem lower_smul_coe (ell : ℕ) (z : ℍ) :
    (↑(lowerUnipotent ell • z) : ℂ) =
      (z : ℂ) / (1 + (ell : ℂ) * z) := by
  rw [UpperHalfPlane.coe_specialLinearGroup_apply]
  simp [lowerUnipotent, Matrix.of_apply]
  ring

/-- The actual source eta quotient is invariant under the lower unipotent
on the upper half-plane, rather than only under its complex fraction. -/
theorem source_lower_quotient (ell : ℕ) (positive : 0 < ell) (z : ℍ) :
    SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
        (lowerUnipotent ell • z) =
      SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) z := by
  unfold SEAEtaHolomorphic.quotientOnH
  rw [lower_smul_coe]
  exact source_lower_fraction ell positive z z.2

/-- The source eta character is one on the lower unipotent generator. -/
theorem source_eta_character_lower (ell : ℕ) (positive : 0 < ell) :
    SEAEtaGamma0Character.etaCharacter ell (SEAEtaParameters.sourceS ell) positive
      ⟨lowerUnipotent ell, lower_mem_gamma0 ell⟩ = 1 := by
  change SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
      (lowerUnipotent ell • UpperHalfPlane.I) /
      SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
        UpperHalfPlane.I = 1
  rw [source_lower_quotient ell positive UpperHalfPlane.I]
  exact div_self (SEAEtaHolomorphic.quotient_nonzero UpperHalfPlane.I ell
    (SEAEtaParameters.sourceS ell) positive)

end Cryptopals.SEAEtaNewmanLower
