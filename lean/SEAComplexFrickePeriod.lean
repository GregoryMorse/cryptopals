import SEAComplexExceptionalScale
import Mathlib.Tactic

/-! The exceptional quotient's period lattice is homothetic to the
Fricke-parameter lattice: `(-1/τ) * <1/ell, τ> = <1,-1/(ell*τ)>`. -/
namespace Cryptopals.SEAComplexFrickePeriod

open SEAComplexLatticeCoordinates
open SEAComplexExceptionalPeriodEquality
open SEAComplexExceptionalScale
open SEAComplexPeriodPair

noncomputable def frickeParameter (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] : UpperHalfPlane :=
  ⟨-1 / ((ell : ℂ) * (τ : ℂ)), by
    have positive := UpperHalfPlane.im_inv_neg_coe_pos
      (scaledExceptionalParameter τ ell)
    simpa [scaledExceptionalParameter, div_eq_mul_inv] using positive⟩

theorem fricke_parameter_coe (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] :
    (frickeParameter τ ell : ℂ) =
      -1 / ((ell : ℂ) * (τ : ℂ)) := rfl

theorem exceptional_fricke_lattice_iff (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (w : ℂ) :
    w ∈ (exceptionalPeriodPair τ ell).lattice.toAddSubgroup ↔
      (-1/(τ : ℂ)) * w ∈ integerLattice (frickeParameter τ ell) := by
  rw [Submodule.mem_toAddSubgroup, PeriodPair.mem_lattice]
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (NeZero.ne ell)
  have factorNonzero : (-1/(τ : ℂ)) ≠ 0 := by
    exact div_ne_zero (by norm_num) τ.ne_zero
  constructor
  · rintro ⟨m, n, hmn⟩
    refine ⟨-n, m, ?_⟩
    rw [← hmn]
    simp only [exceptionalPeriodPair, frickeParameter]
    field_simp [τ.ne_zero, ellNonzero]
    push_cast
    ring
  · rintro ⟨m, n, hmn⟩
    refine ⟨n, -m, ?_⟩
    apply (mul_left_cancel₀ factorNonzero)
    rw [hmn]
    simp only [exceptionalPeriodPair, frickeParameter]
    field_simp [τ.ne_zero, ellNonzero]
    push_cast
    ring

end Cryptopals.SEAComplexFrickePeriod
