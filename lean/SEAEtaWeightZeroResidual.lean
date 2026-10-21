import Mathlib.NumberTheory.ModularForms.LevelOne.DimensionFormula

/-! A holomorphic level-one, weight-zero residual with its constant cusp
coefficient cancelled must vanish. This is the analytic uniqueness step
needed after the source's descending `j` extraction. -/

namespace Cryptopals.SEAEtaWeightZeroResidual

open ModularForm UpperHalfPlane
open scoped MatrixGroups Manifold

theorem zero_of_constant_cusp_coefficient (f : ModularForm 𝒮ℒ 0)
    (constantZero : (qExpansion 1 f).coeff 0 = 0) : f = 0 := by
  let cusp : CuspForm 𝒮ℒ 0 := ModularForm.toCuspForm f constantZero
  have zero : cusp = 0 :=
    rank_zero_iff_forall_zero.mp
      (CuspForm.rank_eq_zero_of_weight_lt_twelve (k := 0) (by norm_num)) cusp
  ext z
  have value := congrArg (fun g : CuspForm 𝒮ℒ 0 => g z) zero
  simpa [cusp, ModularForm.toCuspForm_apply] using value

/-- The form in which the source residual will be used: global invariance,
interior holomorphicity, and decay at the sole level-one cusp force zero. -/
theorem zero_of_invariant_holomorphic_cusp (f : ℍ → ℂ)
    (invariant : ∀ A : SL(2, ℤ), (f ∣[(0 : ℤ)] A) = f)
    (holomorphic : MDiff f)
    (zeroAtInfinity : IsZeroAtImInfty f) : f = 0 := by
  let cusp : CuspForm 𝒮ℒ 0 := {
    toFun := f
    slash_action_eq' A member := by
      obtain ⟨A, rfl⟩ := member
      simpa [Matrix.SpecialLinearGroup.mapGL, SL_slash] using invariant A
    holo' := holomorphic
    zero_at_cusps' {c} hc := by
      rw [Subgroup.IsArithmetic.isCusp_iff_isCusp_SL2Z] at hc
      rw [OnePoint.isZeroAt_iff_forall_SL2Z hc]
      intro A _
      simpa only [SL_slash, invariant A] using zeroAtInfinity
  }
  have zero : cusp = 0 :=
    rank_zero_iff_forall_zero.mp
      (CuspForm.rank_eq_zero_of_weight_lt_twelve (k := 0) (by norm_num)) cusp
  funext z
  have value := congrArg (fun g : CuspForm 𝒮ℒ 0 => g z) zero
  exact value

end Cryptopals.SEAEtaWeightZeroResidual
