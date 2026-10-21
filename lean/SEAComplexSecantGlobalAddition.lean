import SEAComplexSecantLocalAddition
import SEAComplexWeierstrassFibers

import Mathlib.Tactic

set_option autoImplicit false

/-! The local chord identity continues over the connected complement of
the lattice and the two translates of the fixed point. The fiber theorem
shows this domain contains every regular secant with distinct x-values. -/
namespace Cryptopals.SEAComplexSecantGlobalAddition

open SEAComplexPeriodPair
open SEAComplexSecantDifferential
open SEAComplexSecantOrigin
open SEAComplexSecantLocalAddition
open SEAComplexWeierstrassFibers
open scoped Topology

def secantDomain (α : UpperHalfPlane) (w : ℂ) : Set ℂ :=
  {z | z ∉ (basePeriodPair α).lattice ∧
    z - w ∉ (basePeriodPair α).lattice ∧
    z + w ∉ (basePeriodPair α).lattice}

theorem secantDomain_preconnected (α : UpperHalfPlane) (w : ℂ) :
    IsPreconnected (secantDomain α w) := by
  let L := basePeriodPair α
  let A : Set ℂ := (fun z => z - w) ⁻¹' (L.lattice : Set ℂ)
  let B : Set ℂ := (fun z => z + w) ⁻¹' (L.lattice : Set ℂ)
  have latticeCountable : (L.lattice : Set ℂ).Countable :=
    Set.countable_coe_iff.mp (countable_of_Lindelof_of_discrete (X := L.lattice))
  have injA : Function.Injective (fun z : ℂ => z - w) := by
    intro x y h
    exact add_right_cancel (by simpa only [sub_eq_add_neg] using h)
  have injB : Function.Injective (fun z : ℂ => z + w) := by
    intro x y h
    exact add_right_cancel h
  have countA : A.Countable := latticeCountable.preimage injA
  have countB : B.Countable := latticeCountable.preimage injB
  have exceptionCountable : ((L.lattice : Set ℂ) ∪ A ∪ B).Countable :=
    (latticeCountable.union countA).union countB
  have connected : IsPreconnected (((L.lattice : Set ℂ) ∪ A ∪ B)ᶜ) :=
    (Set.Countable.isConnected_compl_of_one_lt_rank (by simp) exceptionCountable).2
  have hEq : secantDomain α w = (((L.lattice : Set ℂ) ∪ A ∪ B)ᶜ) := by
    ext z
    simp [secantDomain, A, B, L, Set.mem_preimage, and_assoc]
  rw [hEq]
  exact connected

theorem secantDomain_regular (α : UpperHalfPlane) (w z : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice)
    (hz : z ∈ secantDomain α w) :
    z ∉ (basePeriodPair α).lattice ∧
      w + z ∉ (basePeriodPair α).lattice ∧
      (basePeriodPair α).weierstrassP z ≠
        (basePeriodPair α).weierstrassP w := by
  let L := basePeriodPair α
  have hz0 : z ∉ L.lattice := hz.1
  have hsum : w + z ∉ L.lattice := by
    simpa only [add_comm] using hz.2.2
  have hdiff : L.weierstrassP z ≠ L.weierstrassP w := by
    intro heq
    rcases normalized_weierstrassP_same_value_period_or_negative_period
        α z w hz0 hw heq with h | h
    · exact hz.2.1 h
    · exact hz.2.2 h
  exact ⟨hz0, hsum, hdiff⟩

theorem normalized_secant_x_eq_translate_on_domain
    (α : UpperHalfPlane) (w : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice)
    (hcritical : (basePeriodPair α).derivWeierstrassP w ≠ 0) :
    Set.EqOn (normalizedSecantX α w)
      (fun z => (basePeriodPair α).weierstrassP (w + z))
      (secantDomain α w) := by
  let L := basePeriodPair α
  let D := secantDomain α w
  let f : ℂ → ℂ := normalizedSecantX α w
  let g : ℂ → ℂ := fun z => L.weierstrassP (w + z)
  have analyticF : AnalyticOnNhd ℂ f D := by
    intro z hz
    have hregular : z ∉ L.lattice := hz.1
    have hdiff : L.weierstrassP z ≠ L.weierstrassP w :=
      (secantDomain_regular α w z hw hz).2.2
    have hp : AnalyticAt ℂ L.weierstrassP z :=
      L.analyticOnNhd_weierstrassP z hregular
    have hdp : AnalyticAt ℂ L.derivWeierstrassP z :=
      L.analyticOnNhd_derivWeierstrassP z hregular
    have hden : 2 * (L.weierstrassP z - L.weierstrassP w) ≠ 0 := by
      exact mul_ne_zero (by norm_num) (sub_ne_zero.mpr hdiff)
    have hslope : AnalyticAt ℂ (normalizedSecantSlope α w) z := by
      unfold normalizedSecantSlope
      fun_prop (disch := assumption)
    change AnalyticAt ℂ
      (fun t => normalizedSecantSlope α w t ^ 2 -
        L.weierstrassP t - L.weierstrassP w) z
    fun_prop (disch := assumption)
  have analyticG : AnalyticOnNhd ℂ g D := by
    intro z hz
    have hregular : w + z ∉ L.lattice :=
      (secantDomain_regular α w z hw hz).2.1
    have hp := L.analyticOnNhd_weierstrassP (w + z) hregular
    simpa only [g, Function.comp_def] using hp.comp_of_eq
      (by fun_prop : AnalyticAt ℂ (fun t : ℂ => w + t) z) rfl
  have nearRegular : ∀ᶠ z in 𝓝[≠] (0 : ℂ), z ∉ L.lattice := by
    have hbase : ∀ᶠ z in 𝓝 (0 : ℂ),
        z ∈ ((L.lattice : Set ℂ) \ {0})ᶜ :=
      L.compl_lattice_sdiff_singleton_mem_nhds 0
    filter_upwards [hbase.filter_mono nhdsWithin_le_nhds,
      self_mem_nhdsWithin] with z hz hne
    exact fun hmem => hz ⟨hmem, by simpa using hne⟩
  have regularNegW : -w ∉ L.lattice := by
    intro h
    exact hw (by simpa using neg_mem h)
  have nearMinus : ∀ᶠ z in 𝓝 (0 : ℂ), z - w ∉ L.lattice := by
    have hc : ContinuousAt (fun z : ℂ => z - w) 0 := by fun_prop
    have hbase : ((L.lattice : Set ℂ)ᶜ) ∈ 𝓝 (0 - w) :=
      L.isClosed_lattice.isOpen_compl.mem_nhds (by simpa using regularNegW)
    simpa only [SetLike.mem_coe, Set.mem_compl_iff] using
      hc.tendsto.eventually hbase
  have nearPlus : ∀ᶠ z in 𝓝 (0 : ℂ), z + w ∉ L.lattice := by
    have hc : ContinuousAt (fun z : ℂ => z + w) 0 := by fun_prop
    have hbase : ((L.lattice : Set ℂ)ᶜ) ∈ 𝓝 (0 + w) :=
      L.isClosed_lattice.isOpen_compl.mem_nhds (by simpa using hw)
    simpa only [SetLike.mem_coe, Set.mem_compl_iff] using
      hc.tendsto.eventually hbase
  have nearD : ∀ᶠ z in 𝓝[≠] (0 : ℂ), z ∈ D := by
    filter_upwards [nearRegular,
      nearMinus.filter_mono nhdsWithin_le_nhds,
      nearPlus.filter_mono nhdsWithin_le_nhds] with z hr hm hp
    exact ⟨hr, hm, hp⟩
  have hRaw : f =ᶠ[𝓝[≠] (0 : ℂ)] normalizedSecantXOrigin α w := by
    filter_upwards [self_mem_nhdsWithin] with z hz
    have hz0 : z ≠ 0 := by simpa using hz
    simp [f, normalizedSecantXOrigin, hz0]
  have hLocal : f =ᶠ[𝓝[≠] (0 : ℂ)] g := by
    exact hRaw.trans ((normalized_secant_origin_eq_translate α w hw hcritical).filter_mono
      nhdsWithin_le_nhds)
  have hLocal' : ∀ᶠ z in 𝓝 (0 : ℂ), z ≠ 0 → f z = g z :=
    eventually_nhdsWithin_iff.mp hLocal
  obtain ⟨U, hU, hUOpen, h0U⟩ := eventually_nhds_iff.mp hLocal'
  have nearU : ∀ᶠ z in 𝓝[≠] (0 : ℂ), z ∈ U :=
    Filter.Eventually.filter_mono nhdsWithin_le_nhds (hUOpen.mem_nhds h0U)
  obtain ⟨z, ⟨hzD, hzU⟩, hz0⟩ :=
    ((nearD.and nearU).and self_mem_nhdsWithin).exists
  have localAtZ : f =ᶠ[𝓝 z] g := by
    filter_upwards [hUOpen.mem_nhds hzU, isOpen_ne.mem_nhds hz0]
      with t htU ht0
    exact hU t htU ht0
  exact analyticF.eqOn_of_preconnected_of_eventuallyEq analyticG
    (secantDomain_preconnected α w) hzD localAtZ

end Cryptopals.SEAComplexSecantGlobalAddition
