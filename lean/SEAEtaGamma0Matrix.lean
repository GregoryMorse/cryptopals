import Mathlib.NumberTheory.ModularForms.CongruenceSubgroups
import Mathlib.Analysis.Complex.UpperHalfPlane.MoebiusAction
import Mathlib.Tactic

/-! The integral matrix bridge behind the level-`ell` eta quotient.
For `A ∈ Γ₀(ell)`, conjugating its fractional-linear action by the scaling
`z ↦ ell*z` gives another determinant-one integral matrix. -/
namespace Cryptopals.SEAEtaGamma0Matrix

open UpperHalfPlane
open scoped MatrixGroups

theorem gamma0_lower_left_dvd (ell : ℕ) (A : SL(2, ℤ))
    (member : A ∈ CongruenceSubgroup.Gamma0 ell) :
    (ell : ℤ) ∣ A 1 0 := by
  exact (ZMod.intCast_zmod_eq_zero_iff_dvd (A 1 0) ell).mp
    (CongruenceSubgroup.Gamma0_mem.mp member)

/-- The matrix `diag(ell,1) * A * diag(ell,1)⁻¹`, expressed without
division as `[[a,ell*b],[c/ell,d]]`, has determinant one. -/
theorem gamma0_scaled_matrix (ell : ℕ) (A : SL(2, ℤ))
    (member : A ∈ CongruenceSubgroup.Gamma0 ell) :
    ∃ B : SL(2, ℤ),
      B 0 0 = A 0 0 ∧
      B 0 1 = (ell : ℤ) * A 0 1 ∧
      (ell : ℤ) * B 1 0 = A 1 0 ∧
      B 1 1 = A 1 1 := by
  obtain ⟨t, ht⟩ := gamma0_lower_left_dvd ell A member
  let B : Matrix (Fin 2) (Fin 2) ℤ := Matrix.of fun i j =>
    if i = 0 then (if j = 0 then A 0 0 else (ell : ℤ) * A 0 1)
    else (if j = 0 then t else A 1 1)
  have hdet : B.det = 1 := by
    have ha : (A : Matrix (Fin 2) (Fin 2) ℤ).det = 1 := A.property
    rw [Matrix.det_fin_two] at ha ⊢
    rw [ht] at ha
    simpa [B, Matrix.of_apply, mul_assoc, mul_left_comm, mul_comm] using ha
  refine ⟨⟨B, hdet⟩, ?_, ?_, ?_, ?_⟩ <;>
    simp [B, Matrix.of_apply, ht]

/-- At the level of complex Möbius numerators and denominators, scaling the
argument by `ell` conjugates `A` to the integral matrix constructed above.
This cross-multiplication-ready statement also covers a hypothetical zero
denominator; upper-half-plane nonvanishing is needed only when dividing. -/
theorem gamma0_scaled_fraction (ell : ℕ) (A : SL(2, ℤ))
    (member : A ∈ CongruenceSubgroup.Gamma0 ell) :
    ∃ B : SL(2, ℤ),
      (∀ z : ℂ,
        (B 0 0 : ℂ) * ((ell : ℂ) * z) + (B 0 1 : ℂ) =
          (ell : ℂ) * ((A 0 0 : ℂ) * z + (A 0 1 : ℂ))) ∧
      (∀ z : ℂ,
        (B 1 0 : ℂ) * ((ell : ℂ) * z) + (B 1 1 : ℂ) =
          (A 1 0 : ℂ) * z + (A 1 1 : ℂ)) := by
  obtain ⟨B, h00, h01, h10, h11⟩ := gamma0_scaled_matrix ell A member
  refine ⟨B, ?_, ?_⟩
  · intro z
    rw [h00, h01]
    push_cast
    ring
  · intro z
    rw [h11]
    have scaled : (ell : ℂ) * (B 1 0 : ℂ) = (A 1 0 : ℂ) := by
      exact_mod_cast h10
    calc
      (B 1 0 : ℂ) * ((ell : ℂ) * z) + (A 1 1 : ℂ) =
          ((ell : ℂ) * (B 1 0 : ℂ)) * z + (A 1 1 : ℂ) := by ring
      _ = (A 1 0 : ℂ) * z + (A 1 1 : ℂ) := by rw [scaled]

noncomputable def scaleUpper (ell : ℕ) (positive : 0 < ell) (z : ℍ) : ℍ :=
  ⟨(ell : ℂ) * z, by
    have scalePositive : (0 : ℝ) < ell := by exact_mod_cast positive
    simpa [Complex.mul_im] using mul_pos scalePositive z.im_pos⟩

/-- The level-scaling map commutes with the `Γ₀(ell)` action after replacing
the acting matrix by its integral conjugate. -/
theorem scale_upper_smul (ell : ℕ) (positive : 0 < ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : ℍ) :
    ∃ B : SL(2, ℤ),
      scaleUpper ell positive (A • z) = B • scaleUpper ell positive z := by
  obtain ⟨B, numerator, denominator⟩ := gamma0_scaled_fraction ell A member
  refine ⟨B, ?_⟩
  apply UpperHalfPlane.ext
  change (ell : ℂ) * ↑(A • z) = ↑(B • scaleUpper ell positive z)
  rw [UpperHalfPlane.coe_specialLinearGroup_apply A z,
    UpperHalfPlane.coe_specialLinearGroup_apply B (scaleUpper ell positive z)]
  change (ell : ℂ) *
      (((A 0 0 : ℂ) * z + (A 0 1 : ℂ)) /
        ((A 1 0 : ℂ) * z + (A 1 1 : ℂ))) =
      (((B 0 0 : ℂ) * ((ell : ℂ) * z) + (B 0 1 : ℂ)) /
        ((B 1 0 : ℂ) * ((ell : ℂ) * z) + (B 1 1 : ℂ)))
  rw [numerator z, denominator z]
  ring

end Cryptopals.SEAEtaGamma0Matrix
