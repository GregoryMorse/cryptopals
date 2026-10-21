import SEAComplexSecantAsymptotic
import SEAComplexSecantPoint
import SEAComplexWeierstrassLaurent
import SEAComplexWeierstrassReciprocalOrder

import Mathlib.Tactic

set_option autoImplicit false

/-! The first-order secant limit at the lattice origin. The Laurent
leading terms suffice after cancellation; no higher series coefficient
is needed. -/
namespace Cryptopals.SEAComplexSecantLimit

open SEAComplexPeriodPair
open SEAComplexWeierstrassLaurent
open SEAComplexSecantDifferential
open SEAComplexSecantAsymptotic
open SEAComplexWeierstrassReciprocalOrder
open scoped Topology

theorem normalized_secant_rational_limit (α : UpperHalfPlane)
    (a b A B : ℂ) :
    Filter.Tendsto
      (fun z : ℂ =>
        ((12 * a ^ 2 - A) * (z ^ 3 * (basePeriodPair α).weierstrassP z) -
          (4 * a ^ 3 + A * a + 2 * B) * z ^ 3 -
          2 * b * (z ^ 3 * (basePeriodPair α).derivWeierstrassP z)) /
          (4 * (z ^ 2 * ((basePeriodPair α).weierstrassP z - a)) ^ 2))
      (𝓝[≠] (0 : ℂ)) (𝓝 b) := by
  let L := basePeriodPair α
  have hz : Filter.Tendsto (fun z : ℂ => z) (𝓝[≠] (0 : ℂ)) (𝓝 0) :=
    (Filter.tendsto_id : Filter.Tendsto (fun z : ℂ => z) (𝓝 0) (𝓝 0)).mono_left
      nhdsWithin_le_nhds
  have hp := normalized_weierstrassP_leading α
  have hd := normalized_derivWeierstrassP_leading α
  have hp3 : Filter.Tendsto
      (fun z : ℂ => z ^ 3 * L.weierstrassP z)
      (𝓝[≠] (0 : ℂ)) (𝓝 0) := by
    convert hz.mul hp using 1
    · funext t
      ring
    · simp
  have hz3 : Filter.Tendsto (fun z : ℂ => z ^ 3)
      (𝓝[≠] (0 : ℂ)) (𝓝 0) := by
    simpa using hz.pow 3
  have ha0 : Filter.Tendsto (fun z : ℂ => z ^ 2 * a)
      (𝓝[≠] (0 : ℂ)) (𝓝 0) := by
    convert (hz.pow 2).mul (tendsto_const_nhds (x := a)) using 1
    simp
  have hscaled : Filter.Tendsto
      (fun z : ℂ => z ^ 2 * (L.weierstrassP z - a))
      (𝓝[≠] (0 : ℂ)) (𝓝 1) := by
    convert hp.sub ha0 using 1
    · funext t
      ring
    · simp
  have hnum : Filter.Tendsto
      (fun z : ℂ =>
        (12 * a ^ 2 - A) * (z ^ 3 * L.weierstrassP z) -
          (4 * a ^ 3 + A * a + 2 * B) * z ^ 3 -
          2 * b * (z ^ 3 * L.derivWeierstrassP z))
      (𝓝[≠] (0 : ℂ)) (𝓝 (4 * b)) := by
    have h₁ := (tendsto_const_nhds (x := 12 * a ^ 2 - A)).mul hp3
    have h₂ := (tendsto_const_nhds
      (x := 4 * a ^ 3 + A * a + 2 * B)).mul hz3
    have h₃ := (tendsto_const_nhds (x := 2 * b)).mul hd
    convert (h₁.sub h₂).sub h₃ using 1
    ring
  have hden : Filter.Tendsto
      (fun z : ℂ => 4 * (z ^ 2 * (L.weierstrassP z - a)) ^ 2)
      (𝓝[≠] (0 : ℂ)) (𝓝 4) := by
    convert (tendsto_const_nhds (x := (4 : ℂ))).mul (hscaled.pow 2) using 1
    ring
  convert hnum.div hden (by norm_num : (4 : ℂ) ≠ 0) using 1
  ring

theorem normalized_secant_x_first_order (α : UpperHalfPlane)
    (w : ℂ) (hw : w ∉ (basePeriodPair α).lattice) :
    Filter.Tendsto
      (fun z : ℂ =>
        (normalizedSecantX α w z -
          (basePeriodPair α).weierstrassP w) / z)
      (𝓝[≠] (0 : ℂ))
      (𝓝 ((basePeriodPair α).derivWeierstrassP w)) := by
  let L := basePeriodPair α
  let a := L.weierstrassP w
  let b := L.derivWeierstrassP w
  have hregular : ∀ᶠ z in 𝓝[≠] (0 : ℂ), z ∉ L.lattice := by
    have hbase : ∀ᶠ z in 𝓝 (0 : ℂ),
        z ∈ ((L.lattice : Set ℂ) \ {0})ᶜ :=
      L.compl_lattice_sdiff_singleton_mem_nhds 0
    filter_upwards [hbase.filter_mono nhdsWithin_le_nhds,
      self_mem_nhdsWithin] with z hz hne
    exact fun hmem => hz ⟨hmem, by simpa using hne⟩
  have hdistinct : ∀ᶠ z in 𝓝[≠] (0 : ℂ), L.weierstrassP z ≠ a := by
    have hmer : MeromorphicAt
        (fun z : ℂ => (L.weierstrassP z - a)⁻¹) 0 := by fun_prop
    have hfinite : meromorphicOrderAt
        (fun z : ℂ => (L.weierstrassP z - a)⁻¹) 0 ≠ ⊤ := by
      rw [normalized_reciprocal_order_at_lattice α a 0 (zero_mem _)]
      exact WithTop.coe_ne_top
    have hInv := (meromorphicOrderAt_ne_top_iff_eventually_ne_zero hmer).mp hfinite
    filter_upwards [hInv] with z hnonzero
    exact fun heq => hnonzero (by simp [heq])
  have hlimit := normalized_secant_rational_limit α a b L.g₂ L.g₃
  have hnear :
      (fun z : ℂ => (normalizedSecantX α w z - a) / z) =ᶠ[𝓝[≠] (0 : ℂ)]
      (fun z : ℂ =>
        ((12 * a ^ 2 - L.g₂) * (z ^ 3 * L.weierstrassP z) -
          (4 * a ^ 3 + L.g₂ * a + 2 * L.g₃) * z ^ 3 -
          2 * b * (z ^ 3 * L.derivWeierstrassP z)) /
          (4 * (z ^ 2 * (L.weierstrassP z - a)) ^ 2)) := by
    filter_upwards [hregular, hdistinct, self_mem_nhdsWithin]
      with z hz hdiff hz0
    have hz0' : z ≠ 0 := by simpa using hz0
    have hx := L.derivWeierstrassP_sq z hz
    have ha := L.derivWeierstrassP_sq w hw
    have hAlg := secant_x_sub_fixed_value
      (L.weierstrassP z) (L.derivWeierstrassP z) a b
      L.g₂ L.g₃ hx ha hdiff
    calc
      (normalizedSecantX α w z - a) / z =
          (((L.derivWeierstrassP z - b) /
              (2 * (L.weierstrassP z - a))) ^ 2 -
            L.weierstrassP z - 2 * a) / z := by
        unfold normalizedSecantX normalizedSecantSlope
        ring
      _ = (((12 * a ^ 2 - L.g₂) * L.weierstrassP z -
            4 * a ^ 3 - L.g₂ * a - 2 * L.g₃ -
            2 * b * L.derivWeierstrassP z) /
            (4 * (L.weierstrassP z - a) ^ 2)) / z := by
        rw [hAlg]
      _ = _ := by
        field_simp [hz0', sub_ne_zero.mpr hdiff]
        ring
  exact hlimit.congr' hnear.symm

end Cryptopals.SEAComplexSecantLimit
