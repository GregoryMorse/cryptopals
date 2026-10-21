import SEAComplexAnalyticODEUniqueness

import Mathlib.Tactic

set_option autoImplicit false

/-! Two translates of the normalized Weierstrass function with identical
value and first derivative agree locally. The proof uses the actual global
second-derivative identity and analytic ODE uniqueness. -/
namespace Cryptopals.SEAComplexWeierstrassTranslateUniqueness

open SEAComplexPeriodPair
open SEAComplexWeierstrassDifferential
open SEAComplexAnalyticODEUniqueness
open scoped Topology

theorem normalized_equal_coordinates_imply_local_translate_eq
    (α : UpperHalfPlane) (z w : ℂ)
    (regularZ : z ∉ (basePeriodPair α).lattice)
    (regularW : w ∉ (basePeriodPair α).lattice)
    (sameP : (basePeriodPair α).weierstrassP z =
      (basePeriodPair α).weierstrassP w)
    (sameDerivative : (basePeriodPair α).derivWeierstrassP z =
      (basePeriodPair α).derivWeierstrassP w) :
    (fun t : ℂ => (basePeriodPair α).weierstrassP (z + t)) =ᶠ[𝓝 (0 : ℂ)]
      (fun t => (basePeriodPair α).weierstrassP (w + t)) := by
  let L := basePeriodPair α
  let f : ℂ → ℂ := fun t => L.weierstrassP (z + t)
  let g : ℂ → ℂ := fun t => L.weierstrassP (w + t)
  have analyticF : AnalyticAt ℂ f 0 := by
    dsimp [f]
    have hp := L.analyticOnNhd_weierstrassP z regularZ
    simpa only [Function.comp_def] using hp.comp_of_eq
      (by fun_prop : AnalyticAt ℂ (fun t : ℂ => z + t) 0) (by simp)
  have analyticG : AnalyticAt ℂ g 0 := by
    dsimp [g]
    have hp := L.analyticOnNhd_weierstrassP w regularW
    simpa only [Function.comp_def] using hp.comp_of_eq
      (by fun_prop : AnalyticAt ℂ (fun t : ℂ => w + t) 0) (by simp)
  have firstF : deriv f = fun t => L.derivWeierstrassP (z + t) := by
    funext t
    simp only [f, deriv_comp_const_add, L.deriv_weierstrassP]
  have firstG : deriv g = fun t => L.derivWeierstrassP (w + t) := by
    funext t
    simp only [g, deriv_comp_const_add, L.deriv_weierstrassP]
  have valueEq : f 0 = g 0 := by simpa [f, g] using sameP
  have derivativeEq : deriv f 0 = deriv g 0 := by
    simpa only [firstF, firstG, add_zero] using sameDerivative
  have regularNearZ : ∀ᶠ t in 𝓝 (0 : ℂ), z + t ∉ L.lattice := by
    have hc : ContinuousAt (fun t : ℂ => z + t) 0 := by fun_prop
    have hbase : ((L.lattice : Set ℂ)ᶜ) ∈ 𝓝 (z + 0) := by
      simpa only [add_zero] using L.isClosed_lattice.isOpen_compl.mem_nhds regularZ
    simpa only [SetLike.mem_coe, Set.mem_compl_iff] using
      hc.tendsto.eventually hbase
  have regularNearW : ∀ᶠ t in 𝓝 (0 : ℂ), w + t ∉ L.lattice := by
    have hc : ContinuousAt (fun t : ℂ => w + t) 0 := by fun_prop
    have hbase : ((L.lattice : Set ℂ)ᶜ) ∈ 𝓝 (w + 0) := by
      simpa only [add_zero] using L.isClosed_lattice.isOpen_compl.mem_nhds regularW
    simpa only [SetLike.mem_coe, Set.mem_compl_iff] using
      hc.tendsto.eventually hbase
  have equation :
      (fun t => deriv (deriv f) t - deriv (deriv g) t) =ᶠ[𝓝 (0 : ℂ)]
        (fun t => 6 * (f t + g t) * (f t - g t)) := by
    filter_upwards [regularNearZ, regularNearW] with t hzt hwt
    rw [firstF, firstG, deriv_comp_const_add, deriv_comp_const_add,
      normalized_second_derivative α (z + t) hzt,
      normalized_second_derivative α (w + t) hwt]
    dsimp [f, g]
    ring
  exact eventually_eq_of_cubic_second_derivatives f g 0
    analyticF analyticG valueEq derivativeEq equation

end Cryptopals.SEAComplexWeierstrassTranslateUniqueness
