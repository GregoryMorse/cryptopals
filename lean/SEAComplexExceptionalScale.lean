import SEAComplexExceptionalPeriodEquality
import Mathlib.Tactic

/-! Multiplying the exceptional target lattice `<1/ell, τ>` by `ell`
gives the conventional period lattice `<1, ell*τ>`. This identifies the
upper-half-plane argument used by the Fricke eta relation. -/
namespace Cryptopals.SEAComplexExceptionalScale

open SEAComplexLatticeCoordinates
open SEAComplexExceptionalPeriodEquality
open SEAComplexPeriodPair

noncomputable def scaledExceptionalParameter (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] : UpperHalfPlane :=
  ⟨(ell : ℂ) * (τ : ℂ), by
    have positive : (0 : ℝ) < ell := by
      exact_mod_cast (NeZero.pos ell)
    simpa [Complex.mul_im] using mul_pos positive τ.coe_im_pos⟩

theorem scaled_exceptional_parameter_coe (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] :
    (scaledExceptionalParameter τ ell : ℂ) = (ell : ℂ) * (τ : ℂ) := rfl

theorem scaled_exceptional_lattice_iff (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (w : ℂ) :
    w ∈ (exceptionalPeriodPair τ ell).lattice.toAddSubgroup ↔
      (ell : ℂ) * w ∈ integerLattice (scaledExceptionalParameter τ ell) := by
  rw [Submodule.mem_toAddSubgroup, PeriodPair.mem_lattice]
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (NeZero.ne ell)
  constructor
  · rintro ⟨m, n, hmn⟩
    refine ⟨m, n, ?_⟩
    rw [← hmn]
    simp only [exceptionalPeriodPair, scaledExceptionalParameter]
    field_simp
  · rintro ⟨m, n, hmn⟩
    refine ⟨m, n, ?_⟩
    apply (mul_left_cancel₀ ellNonzero)
    rw [hmn]
    simp only [exceptionalPeriodPair, scaledExceptionalParameter]
    field_simp

end Cryptopals.SEAComplexExceptionalScale
