import SEAComplexWeierstrassFibers

import Mathlib.Tactic

set_option autoImplicit false

/-! A reciprocal of `℘ - a` has a zero of order two at every lattice
point. This is the removable-singularity input for the surjectivity proof. -/
namespace Cryptopals.SEAComplexWeierstrassReciprocalOrder

open SEAComplexPeriodPair

theorem normalized_reciprocal_order_at_lattice
    (α : UpperHalfPlane) (a l : ℂ)
    (hl : l ∈ (basePeriodPair α).lattice) :
    meromorphicOrderAt
      (fun z : ℂ => ((basePeriodPair α).weierstrassP z - a)⁻¹) l = 2 := by
  let L := basePeriodPair α
  have hconst : (0 : WithTop ℤ) ≤
      meromorphicOrderAt (fun _ : ℂ => -a) l :=
    (analyticAt_const : AnalyticAt ℂ (fun _ : ℂ => -a) l).meromorphicOrderAt_nonneg
  have hlt : meromorphicOrderAt L.weierstrassP l <
      meromorphicOrderAt (fun _ : ℂ => -a) l := by
    rw [L.order_weierstrassP l hl]
    exact lt_of_lt_of_le
      (WithTop.coe_lt_coe.mpr (show (-2 : ℤ) < 0 by omega)) hconst
  have hsub : meromorphicOrderAt
      (fun z : ℂ => L.weierstrassP z - a) l = -2 := by
    have h := meromorphicOrderAt_add_eq_left_of_lt
      (f₁ := L.weierstrassP) (f₂ := fun _ : ℂ => -a)
      (by fun_prop : MeromorphicAt (fun _ : ℂ => -a) l) hlt
    convert h.trans (L.order_weierstrassP l hl) using 1
  change meromorphicOrderAt
    ((fun z : ℂ => L.weierstrassP z - a)⁻¹) l = 2
  rw [meromorphicOrderAt_inv, hsub]
  norm_num

end Cryptopals.SEAComplexWeierstrassReciprocalOrder
