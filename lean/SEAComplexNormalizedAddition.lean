import SEAComplexRegularAddition
import SEAComplexNormalizedPointNegation

import Mathlib.Tactic

set_option autoImplicit false

/-! The normalized complex torus map preserves addition for every pair.
The regular-triple case is the analytic secant theorem plus an auxiliary
point; lattice and zero-sum cases use the proved identity and inverse maps. -/
namespace Cryptopals.SEAComplexNormalizedAddition

open SEAComplexPeriodPair
open SEAComplexAnalyticPointCompatibility
open SEAComplexNormalizedPointNegation
open SEAComplexRegularAddition

theorem normalized_torus_add_representatives
    (α : UpperHalfPlane) (a b : ℂ) :
    normalizedTorusPoint α
        (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup (a + b)) =
      normalizedTorusPoint α
          (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup a) +
        normalizedTorusPoint α
          (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup b) := by
  let L := basePeriodPair α
  let q := QuotientAddGroup.mk' L.lattice.toAddSubgroup
  let F : ℂ → WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve α) :=
    fun z => normalizedTorusPoint α (q z)
  change F (a + b) = F a + F b
  have qAdd (u v : ℂ) : q (u + v) = q u + q v := map_add q u v
  have qZero (u : ℂ) (hu : u ∈ L.lattice) : q u = 0 := by
    change QuotientAddGroup.mk' L.lattice.toAddSubgroup u =
      QuotientAddGroup.mk' L.lattice.toAddSubgroup 0
    apply QuotientAddGroup.eq_iff_sub_mem.mpr
    change u - 0 ∈ L.lattice.toAddSubgroup
    simpa using hu
  by_cases ha : a ∈ L.lattice
  · have hqa := qZero a ha
    have hFa : F a = 0 := normalizedTorusPoint_mk_lattice α a ha
    calc
      F (a + b) = normalizedTorusPoint α (q a + q b) := by
        change normalizedTorusPoint α (q (a + b)) = _
        rw [qAdd]
      _ = F b := by rw [hqa, zero_add]
      _ = F a + F b := by rw [hFa, zero_add]
  by_cases hb : b ∈ L.lattice
  · have hqb := qZero b hb
    have hFb : F b = 0 := normalizedTorusPoint_mk_lattice α b hb
    calc
      F (a + b) = normalizedTorusPoint α (q a + q b) := by
        change normalizedTorusPoint α (q (a + b)) = _
        rw [qAdd]
      _ = F a := by rw [hqb, add_zero]
      _ = F a + F b := by rw [hFb, add_zero]
  by_cases hab : a + b ∈ L.lattice
  · have hqsum : q a + q b = 0 := by
      rw [← qAdd]
      exact qZero (a + b) hab
    have hqb : q b = -q a := eq_neg_of_add_eq_zero_right hqsum
    have hFb : F b = -F a := by
      change normalizedTorusPoint α (q b) = -normalizedTorusPoint α (q a)
      rw [hqb]
      exact normalizedTorusPoint_neg α (q a)
    have hFab : F (a + b) = 0 :=
      normalizedTorusPoint_mk_lattice α (a + b) hab
    rw [hFab, hFb]
    exact (add_neg_cancel (F a)).symm
  exact normalized_torus_add_of_regular_triple α a b ha hb hab

theorem normalized_torus_add
    (α : UpperHalfPlane)
    (q r : ℂ ⧸ (basePeriodPair α).lattice.toAddSubgroup) :
    normalizedTorusPoint α (q + r) =
      normalizedTorusPoint α q + normalizedTorusPoint α r := by
  induction q using Quotient.inductionOn with
  | h a =>
    induction r using Quotient.inductionOn with
    | h b =>
      exact normalized_torus_add_representatives α a b

end Cryptopals.SEAComplexNormalizedAddition
