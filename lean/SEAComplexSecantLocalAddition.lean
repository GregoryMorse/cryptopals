import SEAComplexSecantSecondDerivative

import Mathlib.Tactic

set_option autoImplicit false

/-! The chord coordinate and a translated Weierstrass function have the
same analytic initial data and second-order equation. Thus they agree
locally at every noncritical fixed point. -/
namespace Cryptopals.SEAComplexSecantLocalAddition

open SEAComplexPeriodPair
open SEAComplexSecantOrigin
open SEAComplexSecantAnalyticOrigin
open SEAComplexSecantSecondDerivative
open SEAComplexWeierstrassDifferential
open SEAComplexAnalyticODEUniqueness
open scoped Topology

theorem normalized_secant_origin_eq_translate
    (α : UpperHalfPlane) (w : ℂ)
    (hw : w ∉ (basePeriodPair α).lattice)
    (hcritical : (basePeriodPair α).derivWeierstrassP w ≠ 0) :
    normalizedSecantXOrigin α w =ᶠ[𝓝 (0 : ℂ)]
      (fun z => (basePeriodPair α).weierstrassP (w + z)) := by
  let L := basePeriodPair α
  let f : ℂ → ℂ := normalizedSecantXOrigin α w
  let g : ℂ → ℂ := fun z => L.weierstrassP (w + z)
  have analyticF : AnalyticAt ℂ f 0 :=
    normalized_secant_x_origin_analyticAt α w hw
  have analyticG : AnalyticAt ℂ g 0 := by
    dsimp [g]
    have hp := L.analyticOnNhd_weierstrassP w hw
    simpa only [Function.comp_def] using hp.comp_of_eq
      (by fun_prop : AnalyticAt ℂ (fun z : ℂ => w + z) 0) (by simp)
  have valueEq : f 0 = g 0 := by
    simp [f, g, L, normalizedSecantXOrigin]
  have firstG : deriv g = fun z => L.derivWeierstrassP (w + z) := by
    funext z
    simp only [g, deriv_comp_const_add, L.deriv_weierstrassP]
  have derivativeEq : deriv f 0 = deriv g 0 := by
    rw [firstG]
    simpa only [f, add_zero] using
      (normalized_secant_x_origin_derivative α w hw).deriv
  have regularNearW : ∀ᶠ z in 𝓝 (0 : ℂ), w + z ∉ L.lattice := by
    have hc : ContinuousAt (fun z : ℂ => w + z) 0 := by fun_prop
    have hbase : ((L.lattice : Set ℂ)ᶜ) ∈ 𝓝 (w + 0) := by
      simpa only [add_zero] using L.isClosed_lattice.isOpen_compl.mem_nhds hw
    simpa only [SetLike.mem_coe, Set.mem_compl_iff] using
      hc.tendsto.eventually hbase
  have equation :
      (fun z => deriv (deriv f) z - deriv (deriv g) z) =ᶠ[𝓝 (0 : ℂ)]
        (fun z => 6 * (f z + g z) * (f z - g z)) := by
    filter_upwards [normalized_secant_origin_second_derivative α w hw hcritical,
      regularNearW] with z hf hz
    rw [firstG, deriv_comp_const_add,
      normalized_second_derivative α (w + z) hz, hf]
    dsimp [g]
    ring
  exact eventually_eq_of_cubic_second_derivatives f g 0
    analyticF analyticG valueEq derivativeEq equation

end Cryptopals.SEAComplexSecantLocalAddition
