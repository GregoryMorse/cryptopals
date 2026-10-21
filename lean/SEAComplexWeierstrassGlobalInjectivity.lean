import SEAComplexWeierstrassTranslateContinuation

import Mathlib.Tactic

set_option autoImplicit false

/-! A pair of equal Weierstrass coordinates must differ by a lattice
period. Local ODE uniqueness and analytic continuation give equality on
the common regular domain; the pole order at a shifted lattice point then
rules out any nonperiodic displacement. -/
namespace Cryptopals.SEAComplexWeierstrassGlobalInjectivity

open SEAComplexPeriodPair
open SEAComplexWeierstrassTranslateContinuation
open scoped Topology

theorem normalized_equal_coordinates_imply_period
    (α : UpperHalfPlane) (z w : ℂ)
    (regularZ : z ∉ (basePeriodPair α).lattice)
    (regularW : w ∉ (basePeriodPair α).lattice)
    (sameP : (basePeriodPair α).weierstrassP z =
      (basePeriodPair α).weierstrassP w)
    (sameDerivative : (basePeriodPair α).derivWeierstrassP z =
      (basePeriodPair α).derivWeierstrassP w) :
    z - w ∈ (basePeriodPair α).lattice := by
  let L := basePeriodPair α
  by_contra nonperiod
  let p : ℂ := -z
  have hOtherRegular : w + p ∉ L.lattice := by
    intro h
    apply nonperiod
    have hneg : -(w + p) ∈ L.lattice := neg_mem h
    convert hneg using 1
    dsimp [p]
    ring
  have poleNear : ∀ᶠ t in 𝓝[≠] p, z + t ∉ L.lattice := by
    have hc : ContinuousAt (fun t : ℂ => z + t) p := by fun_prop
    have hbase : (((L.lattice : Set ℂ) \ {0})ᶜ) ∈ 𝓝 (z + p) := by
      simpa only [p, add_neg_cancel] using
        L.compl_lattice_sdiff_singleton_mem_nhds 0
    have hnear := hc.tendsto.eventually hbase
    filter_upwards [hnear.filter_mono nhdsWithin_le_nhds, self_mem_nhdsWithin]
      with t ht hne
    have htne : t ≠ p := by simpa using hne
    have hzt : z + t ≠ 0 := by
      intro hz0
      apply htne
      have heq : z + t = z + p := by simpa [p] using hz0
      exact add_left_cancel heq
    have hnot : z + t ∉ (L.lattice : Set ℂ) \ {0} := ht
    exact fun hl => hnot ⟨hl, by simp [hzt]⟩
  have otherNear : ∀ᶠ t in 𝓝[≠] p, w + t ∉ L.lattice := by
    have hc : ContinuousAt (fun t : ℂ => w + t) p := by fun_prop
    have hbase : ((L.lattice : Set ℂ)ᶜ) ∈ 𝓝 (w + p) :=
      L.isClosed_lattice.isOpen_compl.mem_nhds hOtherRegular
    simpa only [SetLike.mem_coe, Set.mem_compl_iff] using
      (hc.tendsto.eventually hbase).filter_mono nhdsWithin_le_nhds
  have eqOn := normalized_equal_coordinates_imply_translate_eqOn α z w
    regularZ regularW sameP sameDerivative
  have eqNear : (fun t : ℂ => L.weierstrassP (z + t)) =ᶠ[𝓝[≠] p]
      (fun t => L.weierstrassP (w + t)) := by
    filter_upwards [poleNear, otherNear] with t hzt hwt
    exact eqOn ⟨hzt, hwt⟩
  have poleOrder : meromorphicOrderAt
      (fun t : ℂ => L.weierstrassP (z + t)) p = -2 := by
    have shiftOrder : meromorphicOrderAt
        (fun t : ℂ => L.weierstrassP (z + t)) p =
        meromorphicOrderAt L.weierstrassP (z + p) := by
      simpa only [Function.comp_def] using
        (meromorphicOrderAt_comp_of_deriv_ne_zero
          (f := L.weierstrassP) (g := fun t : ℂ => z + t) (x := p)
          (by fun_prop) (by simp [deriv_const_add_id]))
    rw [shiftOrder]
    simpa [p] using L.order_weierstrassP 0 (zero_mem _)
  have analyticOther : AnalyticAt ℂ
      (fun t : ℂ => L.weierstrassP (w + t)) p := by
    have hp := L.analyticOnNhd_weierstrassP (w + p) hOtherRegular
    simpa only [Function.comp_def] using hp.comp_of_eq
      (by fun_prop : AnalyticAt ℂ (fun t : ℂ => w + t) p) rfl
  have impossible : (0 : WithTop ℤ) ≤ -2 := by
    calc
      0 ≤ meromorphicOrderAt (fun t : ℂ => L.weierstrassP (w + t)) p :=
        analyticOther.meromorphicOrderAt_nonneg
      _ = meromorphicOrderAt (fun t : ℂ => L.weierstrassP (z + t)) p :=
        (meromorphicOrderAt_congr eqNear).symm
      _ = -2 := poleOrder
  have impossibleInt : (0 : ℤ) ≤ -2 :=
    WithTop.coe_le_coe.mp (by simpa using impossible)
  omega

end Cryptopals.SEAComplexWeierstrassGlobalInjectivity
