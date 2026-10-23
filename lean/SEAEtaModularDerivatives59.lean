import SEAEtaPartialCalculus59
import SEAEtaTargetAlgebra59
import Mathlib.NumberTheory.ModularForms.LevelOne.GradedRing

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Actual source modular derivatives, including the j-function used by
the eta relation. These are analytic results on the upper half-plane. -/
namespace Cryptopals.SEAEtaModularDerivatives59

open Complex ModularForm UpperHalfPlane SEAEtaLogDerivative59

noncomputable def e6 (z : ℂ) : ℂ := ModularForm.E₆ (UpperHalfPlane.ofComplex z)

noncomputable def delta (z : ℂ) : ℂ := (e4 z ^ 3 - e6 z ^ 2) / 1728

noncomputable def jFunction (z : ℂ) : ℂ := e4 z ^ 3 / delta z

theorem e2_regular (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    DifferentiableAt ℂ e2 z := by
  exact UpperHalfPlane.mdifferentiableAt_iff.mp
    (_root_.E2_mdifferentiable (⟨z, upper⟩ : UpperHalfPlane))

theorem e4_regular (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    DifferentiableAt ℂ e4 z := by
  exact UpperHalfPlane.mdifferentiableAt_iff.mp
    (ModularForm.E₄.holo' (⟨z, upper⟩ : UpperHalfPlane))

theorem e6_regular (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    DifferentiableAt ℂ e6 z := by
  exact UpperHalfPlane.mdifferentiableAt_iff.mp
    (ModularForm.E₆.holo' (⟨z, upper⟩ : UpperHalfPlane))

theorem ramanujan_e4 (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    qDeriv e4 z = (e2 z * e4 z - e6 z) / 3 := by
  change (2 * (Real.pi : ℂ) * Complex.I)⁻¹ *
    deriv (fun w => ModularForm.E₄ (UpperHalfPlane.ofComplex w)) z = _
  simpa only [qDeriv, e2, e4, e6, Derivative.normalizedDerivOfComplex,
    Function.comp_def, Pi.smul_apply, smul_eq_mul, Pi.sub_apply, Pi.mul_apply,
    div_eq_inv_mul, UpperHalfPlane.ofComplex_apply_of_im_pos upper] using
    congrFun Derivative.normalizedDerivOfComplex_E₄ (⟨z, upper⟩ : UpperHalfPlane)

theorem ramanujan_e6 (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    qDeriv e6 z = (e2 z * e6 z - e4 z ^ 2) / 2 := by
  change (2 * (Real.pi : ℂ) * Complex.I)⁻¹ *
    deriv (fun w => ModularForm.E₆ (UpperHalfPlane.ofComplex w)) z = _
  simpa only [qDeriv, e2, e4, e6, Derivative.normalizedDerivOfComplex,
    Function.comp_def, Pi.smul_apply, smul_eq_mul, Pi.sub_apply, Pi.mul_apply,
    Pi.pow_apply, div_eq_inv_mul, UpperHalfPlane.ofComplex_apply_of_im_pos upper] using
    congrFun Derivative.normalizedDerivOfComplex_E₆ (⟨z, upper⟩ : UpperHalfPlane)

theorem delta_eq_eta (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    delta z = ModularForm.eta z ^ 24 := by
  simpa only [delta, e4, e6, ModularForm.discriminant,
    UpperHalfPlane.ofComplex_apply_of_im_pos upper] using
    (ModularForm.discriminant_eq_E₄_cube_sub_E₆_sq
      (⟨z, upper⟩ : UpperHalfPlane)).symm

theorem delta_nonzero (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    delta z ≠ 0 := by
  rw [delta_eq_eta z upper]
  exact pow_ne_zero 24 (ModularForm.eta_ne_zero upper)

theorem delta_regular (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    DifferentiableAt ℂ delta z :=
  ((e4_regular z upper).pow 3 |>.sub ((e6_regular z upper).pow 2)).div_const 1728

theorem j_regular (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    DifferentiableAt ℂ jFunction z :=
  ((e4_regular z upper).pow 3).div (delta_regular z upper) (delta_nonzero z upper)

theorem j_agrees (z : UpperHalfPlane) :
    jFunction z = SEAEtaJAnalytic.analyticJQuotient z := by
  rw [jFunction, delta_eq_eta z z.2]
  simp [e4, SEAEtaJAnalytic.analyticJQuotient]

theorem delta_q_derivative (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    qDeriv delta z = e2 z * delta z := by
  have h4 := (e4_regular z upper).hasDerivAt
  have h6 := (e6_regular z upper).hasDerivAt
  unfold qDeriv delta
  rw [(((h4.fun_pow 3).fun_sub (h6.fun_pow 2)).div_const 1728).deriv]
  have hE4 := ramanujan_e4 z upper
  have hE6 := ramanujan_e6 z upper
  unfold qDeriv at hE4 hE6
  linear_combination (norm := ring_nf)
    (e4 z ^ 2 / 576) * hE4 - (e6 z / 864) * hE6

theorem j_q_derivative (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    qDeriv jFunction z = -e4 z ^ 2 * e6 z / delta z := by
  have h4 := (e4_regular z upper).hasDerivAt
  have hdelta := (delta_regular z upper).hasDerivAt
  change (2 * (Real.pi : ℂ) * Complex.I)⁻¹ * deriv
    (fun w => e4 w ^ 3 / delta w) z = _
  rw [((h4.fun_pow 3).fun_div hdelta (delta_nonzero z upper)).deriv]
  calc
    _ = (3 * e4 z ^ 2 * qDeriv e4 z * delta z -
        e4 z ^ 3 * qDeriv delta z) / delta z ^ 2 := by
      unfold qDeriv
      norm_num
      ring
    _ = _ := by
      rw [ramanujan_e4 z upper, delta_q_derivative z upper]
      field_simp [delta_nonzero z upper]
      ring

end Cryptopals.SEAEtaModularDerivatives59
