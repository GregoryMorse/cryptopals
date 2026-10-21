import SEAComplexWeierstrassGlobalInjectivity

import Mathlib.Tactic

set_option autoImplicit false

/-! The normalized analytic map from the complex torus into its smooth
Weierstrass cubic is globally injective. Surjectivity and preservation of
arbitrary addition are separate obligations. -/
namespace Cryptopals.SEAComplexNormalizedTorusInjectivity

open SEAComplexPeriodPair
open SEAComplexAnalyticPointCompatibility
open SEAComplexWeierstrassGlobalInjectivity

theorem normalizedTorusPoint_mk_eq_zero_iff (α : UpperHalfPlane) (z : ℂ) :
    normalizedTorusPoint α
      (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup z) = 0 ↔
        z ∈ (basePeriodPair α).lattice := by
  constructor
  · intro h
    by_contra regular
    rw [normalizedTorusPoint_mk_regular α z regular] at h
    simp [normalizedPoint, WeierstrassCurve.Affine.Point.mk] at h
  · intro period
    exact normalizedTorusPoint_mk_lattice α z period

theorem normalizedTorusPoint_injective (α : UpperHalfPlane) :
    Function.Injective (normalizedTorusPoint α) := by
  intro q r equal
  induction q using Quotient.inductionOn with
  | h z =>
    induction r using Quotient.inductionOn with
    | h w =>
      change normalizedTorusPoint α
        (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup z) =
        normalizedTorusPoint α
          (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup w) at equal
      by_cases hz : z ∈ (basePeriodPair α).lattice
      · have hw : w ∈ (basePeriodPair α).lattice := by
          apply (normalizedTorusPoint_mk_eq_zero_iff α w).mp
          rw [← equal]
          exact (normalizedTorusPoint_mk_eq_zero_iff α z).mpr hz
        apply QuotientAddGroup.eq_iff_sub_mem.mpr
        exact sub_mem hz hw
      · have hw : w ∉ (basePeriodPair α).lattice := by
          intro hw
          have hzero := (normalizedTorusPoint_mk_eq_zero_iff α w).mpr hw
          rw [← equal] at hzero
          exact hz ((normalizedTorusPoint_mk_eq_zero_iff α z).mp hzero)
        have pointEq : normalizedPoint α z hz = normalizedPoint α w hw := by
          simpa only [normalizedTorusPoint_mk_regular α z hz,
            normalizedTorusPoint_mk_regular α w hw] using equal
        have sameP : (basePeriodPair α).weierstrassP z =
            (basePeriodPair α).weierstrassP w := by
          simp only [normalizedPoint, WeierstrassCurve.Affine.Point.mk] at pointEq
          injection pointEq with sameP _
        have sameDerivative : (basePeriodPair α).derivWeierstrassP z =
            (basePeriodPair α).derivWeierstrassP w := by
          simp only [normalizedPoint, WeierstrassCurve.Affine.Point.mk] at pointEq
          injection pointEq with _ hy
          linear_combination 2 * hy
        apply QuotientAddGroup.eq_iff_sub_mem.mpr
        exact normalized_equal_coordinates_imply_period α z w hz hw
          sameP sameDerivative

end Cryptopals.SEAComplexNormalizedTorusInjectivity
