import SEAComplexWeierstrassReciprocalOrder

import Mathlib.Tactic

set_option autoImplicit false

/-! A doubly periodic meromorphic function with a double pole cannot omit
a finite complex value. We apply Liouville's theorem to its reciprocal,
extended by zero at the lattice poles. -/
namespace Cryptopals.SEAComplexWeierstrassSurjectivity

open SEAComplexPeriodPair
open SEAComplexWeierstrassReciprocalOrder
open scoped Topology

private noncomputable def reciprocalExtension (L : PeriodPair) (a z : ℂ) : ℂ :=
  by
    classical
    exact if z ∈ L.lattice then 0 else (L.weierstrassP z - a)⁻¹

private theorem reciprocalExtension_analyticAt_lattice
    (α : UpperHalfPlane) (a l : ℂ)
    (hl : l ∈ (basePeriodPair α).lattice) :
    AnalyticAt ℂ (reciprocalExtension (basePeriodPair α) a) l := by
  let L := basePeriodPair α
  have hnear : reciprocalExtension L a =ᶠ[𝓝[≠] l]
      (fun z : ℂ => (L.weierstrassP z - a)⁻¹) := by
    have hbase : ∀ᶠ z in 𝓝 l, z ∈ ((L.lattice : Set ℂ) \ {l})ᶜ :=
      L.compl_lattice_sdiff_singleton_mem_nhds l
    filter_upwards [hbase.filter_mono nhdsWithin_le_nhds,
      self_mem_nhdsWithin] with z hz hzl
    have hn : z ∉ L.lattice := by
      intro hmem
      exact hz ⟨hmem, by simpa using hzl⟩
    simp [reciprocalExtension, hn]
  have horder : meromorphicOrderAt (reciprocalExtension L a) l = 2 := by
    rw [meromorphicOrderAt_congr hnear]
    exact normalized_reciprocal_order_at_lattice α a l hl
  apply AnalyticAt.of_meromorphicOrderAt_pos
  · rw [horder]
    exact WithTop.coe_lt_coe.mpr (show (0 : ℤ) < 2 by omega)
  · simp [reciprocalExtension, hl]

private theorem reciprocalExtension_analyticAt_regular
    (α : UpperHalfPlane) (a z : ℂ)
    (hz : z ∉ (basePeriodPair α).lattice)
    (hmiss : ∀ w : ℂ, w ∉ (basePeriodPair α).lattice →
      (basePeriodPair α).weierstrassP w ≠ a) :
    AnalyticAt ℂ (reciprocalExtension (basePeriodPair α) a) z := by
  let L := basePeriodPair α
  have hden : L.weierstrassP z - a ≠ 0 := sub_ne_zero.mpr (hmiss z hz)
  have han : AnalyticAt ℂ (fun w : ℂ => (L.weierstrassP w - a)⁻¹) z :=
    ((L.analyticOnNhd_weierstrassP z hz).sub analyticAt_const).inv hden
  have hnear : reciprocalExtension L a =ᶠ[𝓝 z]
      (fun w : ℂ => (L.weierstrassP w - a)⁻¹) := by
    filter_upwards [L.isClosed_lattice.isOpen_compl.mem_nhds hz] with w hw
    have hwn : w ∉ L.lattice := hw
    simp [reciprocalExtension, hwn]
  exact han.congr hnear.symm

private theorem reciprocalExtension_periodic
    (α : UpperHalfPlane) (a z : ℂ) (l : (basePeriodPair α).lattice) :
    reciprocalExtension (basePeriodPair α) a (z + l) =
      reciprocalExtension (basePeriodPair α) a z := by
  classical
  let L := basePeriodPair α
  have hmem : z + (l : ℂ) ∈ L.lattice ↔ z ∈ L.lattice := by
    simpa using (L.lattice.toAddSubgroup.add_mem_cancel_right (y := z) l.2)
  change (if z + (l : ℂ) ∈ L.lattice then 0 else
      (L.weierstrassP (z + l) - a)⁻¹) =
    (if z ∈ L.lattice then 0 else (L.weierstrassP z - a)⁻¹)
  rw [L.weierstrassP_add_coe]
  by_cases hz : z ∈ L.lattice
  · simp [hz, hmem.mpr hz]
  · simp [hz, mt hmem.mp hz]

theorem normalized_weierstrassP_surjective_on_regular
    (α : UpperHalfPlane) (a : ℂ) :
    ∃ z : ℂ, z ∉ (basePeriodPair α).lattice ∧
      (basePeriodPair α).weierstrassP z = a := by
  let L := basePeriodPair α
  by_contra h
  have hmiss : ∀ z : ℂ, z ∉ L.lattice → L.weierstrassP z ≠ a := by
    intro z hz heq
    exact h ⟨z, hz, heq⟩
  have han : ∀ z : ℂ, AnalyticAt ℂ (reciprocalExtension L a) z := by
    intro z
    by_cases hz : z ∈ L.lattice
    · exact reciprocalExtension_analyticAt_lattice α a z hz
    · exact reciprocalExtension_analyticAt_regular α a z hz hmiss
  have hdif : Differentiable ℂ (reciprocalExtension L a) :=
    fun z => (han z).differentiableAt
  have hcompact : IsCompact (Set.range (reciprocalExtension L a)) :=
    IsZLattice.isCompact_range_of_periodic L.lattice _ hdif.continuous
      (by intro z w hw; lift w to L.lattice using hw
          exact reciprocalExtension_periodic α a z w)
  have hconst := hdif.apply_eq_apply_of_bounded hcompact.isBounded
    (L.ω₁ / 2) 0
  have hzero : reciprocalExtension L a 0 = 0 := by
    simp [reciprocalExtension]
  have hregular : L.ω₁ / 2 ∉ L.lattice := L.ω₁_div_two_notMem_lattice
  have hnonzero : reciprocalExtension L a (L.ω₁ / 2) ≠ 0 := by
    have hden : L.weierstrassP (L.ω₁ / 2) - a ≠ 0 :=
      sub_ne_zero.mpr (hmiss _ hregular)
    simpa [reciprocalExtension, hregular] using (inv_ne_zero hden)
  exact hnonzero (hconst.trans hzero)

end Cryptopals.SEAComplexWeierstrassSurjectivity
