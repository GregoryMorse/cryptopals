import SEAComplexWeierstrassLocalInjectivity

import Mathlib.Analysis.Analytic.Order
import Mathlib.Tactic

set_option autoImplicit false

/-! A local analytic uniqueness principle for a homogeneous second-order
equation. The proof uses orders of zeros, avoiding an unverified appeal to
an analytic ODE solver. -/
namespace Cryptopals.SEAComplexAnalyticODEUniqueness

open scoped Topology

theorem eventually_zero_of_second_derivative_eq_mul
    (h a : ℂ → ℂ) (x : ℂ)
    (analyticH : AnalyticAt ℂ h x) (analyticA : AnalyticAt ℂ a x)
    (valueZero : h x = 0) (derivativeZero : deriv h x = 0)
    (equation : (fun z => deriv (deriv h) z) =ᶠ[𝓝 x]
      (fun z => a z * h z)) :
    h =ᶠ[𝓝 x] fun _ => 0 := by
  have first : analyticOrderAt (deriv h) x + 1 = analyticOrderAt h x := by
    simpa only [valueZero, sub_zero] using analyticH.analyticOrderAt_deriv_add_one
  have second : analyticOrderAt (deriv (deriv h)) x + 1 =
      analyticOrderAt (deriv h) x := by
    simpa only [derivativeZero, sub_zero] using
      analyticH.deriv.analyticOrderAt_deriv_add_one
  have combined : analyticOrderAt (deriv (deriv h)) x + 1 + 1 =
      analyticOrderAt h x := by
    rw [second, first]
  have productOrder : analyticOrderAt (deriv (deriv h)) x =
      analyticOrderAt a x + analyticOrderAt h x := by
    exact (analyticOrderAt_congr equation).trans
      (analyticOrderAt_mul analyticA analyticH)
  have lower : analyticOrderAt h x ≤
      analyticOrderAt (deriv (deriv h)) x := by
    rw [productOrder]
    calc
      analyticOrderAt h x = 0 + analyticOrderAt h x := (zero_add _).symm
      _ ≤ analyticOrderAt a x + analyticOrderAt h x :=
        add_le_add_left (zero_le : (0 : ENat) ≤ analyticOrderAt a x) _
  cases order : analyticOrderAt (deriv (deriv h)) x with
  | top =>
      have topOrder : analyticOrderAt h x = ⊤ := by
        simpa [order] using combined.symm
      exact analyticOrderAt_eq_top.mp topOrder
  | coe n =>
      have finiteOrder : analyticOrderAt h x = (n : ENat) + 1 + 1 := by
        simpa [order] using combined.symm
      have impossible : n + 1 + 1 ≤ n := by
        have bound := lower
        rw [finiteOrder, order] at bound
        exact_mod_cast bound
      omega

theorem eventually_eq_of_cubic_second_derivatives
    (f g : ℂ → ℂ) (x : ℂ)
    (analyticF : AnalyticAt ℂ f x) (analyticG : AnalyticAt ℂ g x)
    (valueEq : f x = g x) (derivativeEq : deriv f x = deriv g x)
    (equation : (fun z => deriv (deriv f) z - deriv (deriv g) z) =ᶠ[𝓝 x]
      (fun z => 6 * (f z + g z) * (f z - g z))) :
    f =ᶠ[𝓝 x] g := by
  let h : ℂ → ℂ := fun z => f z - g z
  let a : ℂ → ℂ := fun z => 6 * (f z + g z)
  have analyticH : AnalyticAt ℂ h x := analyticF.sub analyticG
  have analyticA : AnalyticAt ℂ a x := by
    dsimp [a]
    fun_prop
  have valueZero : h x = 0 := sub_eq_zero.mpr valueEq
  have derivativeZero : deriv h x = 0 := by
    rw [show deriv h x = deriv f x - deriv g x from
      deriv_sub analyticF.differentiableAt analyticG.differentiableAt]
    exact sub_eq_zero.mpr derivativeEq
  obtain ⟨U, hU, hUopen, hxU⟩ :=
    eventually_nhds_iff.mp (analyticF.eventually_analyticAt.and
      analyticG.eventually_analyticAt)
  have secondDerivEq :
      (fun z => deriv (deriv h) z) =ᶠ[𝓝 x]
        (fun z => deriv (deriv f) z - deriv (deriv g) z) := by
    filter_upwards [hUopen.mem_nhds hxU] with z hz
    have firstDerivNear : (deriv h) =ᶠ[𝓝 z]
        (fun w => deriv f w - deriv g w) := by
      filter_upwards [hUopen.mem_nhds hz] with w hw
      exact deriv_sub (hU w hw).1.differentiableAt
        (hU w hw).2.differentiableAt
    rw [firstDerivNear.deriv_eq]
    exact deriv_sub ((hU z hz).1.deriv.differentiableAt)
      ((hU z hz).2.deriv.differentiableAt)
  have hEquation : (fun z => deriv (deriv h) z) =ᶠ[𝓝 x]
      (fun z => a z * h z) := by
    filter_upwards [secondDerivEq, equation] with z hsecond heq
    dsimp [a, h]
    rw [hsecond, heq]
  have hZero := eventually_zero_of_second_derivative_eq_mul h a x
    analyticH analyticA valueZero derivativeZero hEquation
  filter_upwards [hZero] with z hz
  exact sub_eq_zero.mp hz

end Cryptopals.SEAComplexAnalyticODEUniqueness
