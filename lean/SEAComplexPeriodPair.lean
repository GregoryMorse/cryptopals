import SEAComplexLatticeNormIndex
import Mathlib.Analysis.SpecialFunctions.Elliptic.Weierstrass
import Mathlib.Tactic

/-! Connect the period lattice used by the SEA coset and superlattice proofs
to Mathlib's analytic Weierstrass-function lattice. This imports the existing
periodicity and curve-equation theorems at the exact lattice `ℤ + τℤ`.
It does not identify the source eta quotient with a Weierstrass invariant. -/
namespace Cryptopals.SEAComplexPeriodPair

open SEAComplexLatticeCoordinates

noncomputable def basePeriodPair (τ : UpperHalfPlane) : PeriodPair where
  ω₁ := 1
  ω₂ := τ
  indep := by
    rw [linearIndependent_fin2]
    change (τ : ℂ) ≠ 0 ∧ ∀ a : ℝ, a • (τ : ℂ) ≠ (1 : ℂ)
    constructor
    · intro zero
      have mapped : latticeMap τ ((0 : ℝ), 1) = latticeMap τ (0, 0) := by
        simpa [latticeMap] using zero
      have equal := lattice_map_injective τ mapped
      have impossible : (1 : ℝ) = 0 := congrArg Prod.snd equal
      norm_num at impossible
    · intro a equal
      have mapped : latticeMap τ ((0 : ℝ), a) = latticeMap τ (1, 0) := by
        simpa [latticeMap, smul_eq_mul] using equal
      have coords := lattice_map_injective τ mapped
      have impossible : (0 : ℝ) = 1 := congrArg Prod.fst coords
      norm_num at impossible

theorem base_lattice_eq (τ : UpperHalfPlane) :
    (basePeriodPair τ).lattice.toAddSubgroup = integerLattice τ := by
  ext w
  rw [Submodule.mem_toAddSubgroup, PeriodPair.mem_lattice]
  constructor
  · rintro ⟨m, n, equal⟩
    exact ⟨m, n, by simpa [basePeriodPair, mul_comm] using equal.symm⟩
  · rintro ⟨m, n, equal⟩
    exact ⟨m, n, by simpa [basePeriodPair, mul_comm] using equal.symm⟩

theorem base_weierstrassP_periodic (τ : UpperHalfPlane)
    (z w : ℂ) (period : w ∈ integerLattice τ) :
    (basePeriodPair τ).weierstrassP (z+w) =
      (basePeriodPair τ).weierstrassP z := by
  have belongs : w ∈ (basePeriodPair τ).lattice := by
    rw [← base_lattice_eq τ] at period
    exact period
  exact (basePeriodPair τ).weierstrassP_add_coe z ⟨w, belongs⟩

theorem base_weierstrass_curve_equation (τ : UpperHalfPlane)
    (z : ℂ) (regular : z ∉ integerLattice τ) :
    (basePeriodPair τ).derivWeierstrassP z ^ 2 =
      4 * (basePeriodPair τ).weierstrassP z ^ 3 -
      (basePeriodPair τ).g₂ * (basePeriodPair τ).weierstrassP z -
      (basePeriodPair τ).g₃ := by
  have outside : z ∉ (basePeriodPair τ).lattice := by
    rw [← base_lattice_eq τ] at regular
    exact regular
  exact (basePeriodPair τ).derivWeierstrassP_sq z outside

end Cryptopals.SEAComplexPeriodPair
