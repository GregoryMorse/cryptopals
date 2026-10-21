import SEAComplexWeierstrassSurjectivity
import SEAComplexNormalizedPointNegation

import Mathlib.Tactic

set_option autoImplicit false

/-! Every complex point of the normalized nonsingular Weierstrass curve
comes from the complex torus. The two solutions for the y coordinate are
obtained from `z` and `-z`. -/
namespace Cryptopals.SEAComplexNormalizedTorusSurjectivity

open SEAComplexPeriodPair
open SEAComplexJInvariant
open SEAComplexAnalyticPointCompatibility
open SEAComplexWeierstrassSurjectivity
open SEAComplexNormalizedPointNegation
open SEAComplexNormalizedTorusInjectivity
open WeierstrassCurve.Affine

theorem normalizedTorusPoint_surjective (α : UpperHalfPlane) :
    Function.Surjective (normalizedTorusPoint α) := by
  intro p
  cases p with
  | zero =>
      exact ⟨0, normalizedTorusPoint_zero α⟩
  | some x y h =>
      obtain ⟨z, hz, hx⟩ :=
        normalized_weierstrassP_surjective_on_regular α x
      let L := basePeriodPair α
      have heq1 := normalized_equation α z hz
      rw [WeierstrassCurve.Affine.equation_iff] at heq1
      have heq2 := h.1
      rw [WeierstrassCurve.Affine.equation_iff] at heq2
      simp only [sourceCurve, zero_mul, add_zero] at heq1 heq2
      rw [hx] at heq1
      have hs : (L.derivWeierstrassP z / 2) ^ 2 = y ^ 2 := by
        linear_combination heq1 - heq2
      have hfactor :
          (L.derivWeierstrassP z / 2 - y) *
            (L.derivWeierstrassP z / 2 + y) = 0 := by
        calc
          _ = (L.derivWeierstrassP z / 2) ^ 2 - y ^ 2 := by ring
          _ = 0 := sub_eq_zero.mpr hs
      rcases mul_eq_zero.mp hfactor with hsame | hopposite
      · have hy : L.derivWeierstrassP z / 2 = y := sub_eq_zero.mp hsame
        refine ⟨QuotientAddGroup.mk' L.lattice.toAddSubgroup z, ?_⟩
        rw [normalizedTorusPoint_mk_regular α z hz]
        simp only [normalizedPoint, WeierstrassCurve.Affine.Point.mk]
        cases hx
        cases hy
        rfl
      · have hneg : -z ∉ L.lattice := by
          intro hne
          exact hz (by simpa using neg_mem hne)
        have hy : L.derivWeierstrassP (-z) / 2 = y := by
          rw [L.derivWeierstrassP_neg]
          calc
            -L.derivWeierstrassP z / 2 = -(L.derivWeierstrassP z / 2) := by ring
            _ = y := by linear_combination -hopposite
        have hxneg : L.weierstrassP (-z) = x := by
          rw [L.weierstrassP_neg]
          exact hx
        refine ⟨QuotientAddGroup.mk' L.lattice.toAddSubgroup (-z), ?_⟩
        rw [normalizedTorusPoint_mk_regular α (-z) hneg]
        simp only [normalizedPoint, WeierstrassCurve.Affine.Point.mk]
        cases hxneg
        cases hy
        rfl

theorem normalizedTorusPoint_bijective (α : UpperHalfPlane) :
    Function.Bijective (normalizedTorusPoint α) :=
  ⟨normalizedTorusPoint_injective α, normalizedTorusPoint_surjective α⟩

end Cryptopals.SEAComplexNormalizedTorusSurjectivity
