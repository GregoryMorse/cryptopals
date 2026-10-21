import SEAComplexAnalyticODEUniqueness

import Mathlib.Tactic

set_option autoImplicit false

/-! Differentiating the Weierstrass first-order cubic is legitimate near an
analytic noncritical point. The nonzero first derivative lets us cancel the
factor that would otherwise lose the second-order equation. -/
namespace Cryptopals.SEAComplexCubicSecondDerivative

open scoped Topology

private noncomputable def cubicResidual (f : ℂ → ℂ) (A B : ℂ) (z : ℂ) : ℂ :=
  deriv f z ^ 2 - 4 * f z ^ 3 + A * f z + B

theorem eventually_second_derivative_of_cubic
    (f : ℂ → ℂ) (x A B : ℂ)
    (analyticF : AnalyticAt ℂ f x)
    (cubic : (fun z => deriv f z ^ 2) =ᶠ[𝓝 x]
      (fun z => 4 * f z ^ 3 - A * f z - B))
    (noncritical : deriv f x ≠ 0) :
    (fun z => deriv (deriv f) z) =ᶠ[𝓝 x]
      (fun z => 6 * f z ^ 2 - A / 2) := by
  have nearNoncritical : ∀ᶠ z in 𝓝 x, deriv f z ≠ 0 :=
    analyticF.deriv.continuousAt.eventually_ne noncritical
  obtain ⟨U, hU, hUOpen, hxU⟩ :=
    eventually_nhds_iff.mp ((cubic.and analyticF.eventually_analyticAt).and
      nearNoncritical)
  filter_upwards [hUOpen.mem_nhds hxU] with z hz
  have hzAnalytic : AnalyticAt ℂ f z := (hU z hz).1.2
  have hzNoncritical : deriv f z ≠ 0 := (hU z hz).2
  have hResidual : cubicResidual f A B =ᶠ[𝓝 z] fun _ => 0 := by
    filter_upwards [hUOpen.mem_nhds hz] with t ht
    dsimp [cubicResidual]
    have heq : deriv f t ^ 2 = 4 * f t ^ 3 - A * f t - B :=
      (hU t ht).1.1
    linear_combination heq
  have hf : HasDerivAt f (deriv f z) z :=
    hzAnalytic.differentiableAt.hasDerivAt
  have hdf : HasDerivAt (deriv f) (deriv (deriv f) z) z :=
    hzAnalytic.deriv.differentiableAt.hasDerivAt
  have hDerivResidual : HasDerivAt (cubicResidual f A B)
      (2 * deriv f z * deriv (deriv f) z -
        12 * f z ^ 2 * deriv f z + A * deriv f z) z := by
    unfold cubicResidual
    convert (((hdf.pow 2).sub ((hf.pow 3).const_mul 4)).add
      (hf.const_mul A)).add_const B using 1
    ring
  have hZero : 2 * deriv f z * deriv (deriv f) z -
      12 * f z ^ 2 * deriv f z + A * deriv f z = 0 := by
    calc
      _ = deriv (cubicResidual f A B) z := hDerivResidual.deriv.symm
      _ = deriv (fun _ : ℂ => (0 : ℂ)) z := hResidual.deriv_eq
      _ = 0 := deriv_const z 0
  have hProduct : deriv f z *
      (2 * deriv (deriv f) z - 12 * f z ^ 2 + A) = 0 := by
    linear_combination hZero
  have hReduced := (mul_eq_zero.mp hProduct).resolve_left hzNoncritical
  linear_combination (1 / 2 : ℂ) * hReduced

end Cryptopals.SEAComplexCubicSecondDerivative
