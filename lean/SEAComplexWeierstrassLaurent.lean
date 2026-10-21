import SEAComplexWeierstrassDifferential

import Mathlib.Tactic

set_option autoImplicit false

/-! The leading Laurent coefficients at the origin follow from Mathlib's
analytic regular parts of `℘` and `℘'`. -/
namespace Cryptopals.SEAComplexWeierstrassLaurent

open SEAComplexPeriodPair
open scoped Topology

theorem normalized_weierstrassP_leading (α : UpperHalfPlane) :
    Filter.Tendsto
      (fun z : ℂ => z ^ 2 * (basePeriodPair α).weierstrassP z)
      (𝓝[≠] (0 : ℂ)) (𝓝 1) := by
  let L := basePeriodPair α
  have hcont : ContinuousAt
      (fun z : ℂ => z ^ 2 * L.weierstrassPExcept 0 z + 1) 0 := by
    have hexcept : ContinuousAt (L.weierstrassPExcept 0) 0 :=
      (L.analyticOnNhd_weierstrassPExcept 0 0 (by simp)).continuousAt
    fun_prop
  have hlim : Filter.Tendsto
      (fun z : ℂ => z ^ 2 * L.weierstrassPExcept 0 z + 1)
      (𝓝[≠] (0 : ℂ)) (𝓝 1) := by
    convert hcont.tendsto.mono_left nhdsWithin_le_nhds using 1
    simp
  apply hlim.congr'
  filter_upwards [self_mem_nhdsWithin] with z hz
  have hz' : z ≠ 0 := by simpa using hz
  have h := L.ite_eq_one_sub_sq_mul_weierstrassP 0 (zero_mem _) z
  simpa [hz'] using h.symm

theorem normalized_derivWeierstrassP_leading (α : UpperHalfPlane) :
    Filter.Tendsto
      (fun z : ℂ => z ^ 3 * (basePeriodPair α).derivWeierstrassP z)
      (𝓝[≠] (0 : ℂ)) (𝓝 (-2)) := by
  let L := basePeriodPair α
  have hcont : ContinuousAt
      (fun z : ℂ => z ^ 3 * L.derivWeierstrassPExcept 0 z - 2) 0 := by
    have hexcept : ContinuousAt (L.derivWeierstrassPExcept 0) 0 :=
      (L.analyticOnNhd_derivWeierstrassPExcept 0 0 (by simp)).continuousAt
    fun_prop
  have hlim : Filter.Tendsto
      (fun z : ℂ => z ^ 3 * L.derivWeierstrassPExcept 0 z - 2)
      (𝓝[≠] (0 : ℂ)) (𝓝 (-2)) := by
    convert hcont.tendsto.mono_left nhdsWithin_le_nhds using 1
    simp
  apply hlim.congr'
  filter_upwards [self_mem_nhdsWithin] with z hz
  have hz' : z ≠ 0 := by simpa using hz
  have h := L.derivWeierstrassPExcept_sub (0 : L.lattice) z
  simp only [Submodule.coe_zero, sub_zero] at h
  field_simp [hz'] at h ⊢
  linear_combination h

end Cryptopals.SEAComplexWeierstrassLaurent
