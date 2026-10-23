import SEAEtaAnalyticNorm
import Mathlib.NumberTheory.ModularForms.RamanujanFormula

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Actual logarithmic derivatives of the ordinary and exceptional eta
conjugates. The derivative is normalized by 1/(2*pi*i), as in the source's
modular derivative target computation. -/
namespace Cryptopals.SEAEtaLogDerivative59

open Complex ModularForm UpperHalfPlane

noncomputable def e2 (z : ℂ) : ℂ := EisensteinSeries.E2 (UpperHalfPlane.ofComplex z)

noncomputable def qLogDeriv (f : ℂ → ℂ) (z : ℂ) : ℂ :=
  (2 * (Real.pi : ℂ) * Complex.I)⁻¹ * logDeriv f z

noncomputable def e4 (z : ℂ) : ℂ := ModularForm.E₄ (UpperHalfPlane.ofComplex z)

noncomputable def qDeriv (f : ℂ → ℂ) (z : ℂ) : ℂ :=
  (2 * (Real.pi : ℂ) * Complex.I)⁻¹ * deriv f z

theorem q_deriv_affine (f : ℂ → ℂ) (a b z : ℂ)
    (regular : DifferentiableAt ℂ f (a * z + b)) :
    qDeriv (fun w => f (a * w + b)) z = a * qDeriv f (a * z + b) := by
  have affine : DifferentiableAt ℂ (fun w : ℂ => a * w + b) z := by fun_prop
  change (2 * (Real.pi : ℂ) * Complex.I)⁻¹ *
    deriv (f ∘ (fun w => a * w + b)) z = _
  rw [deriv_comp z regular affine]
  have derivative : deriv (fun w : ℂ => a * w + b) z = a := by simp
  rw [derivative]
  unfold qDeriv
  ring

/-- Ramanujan's actual E2 derivative at every affine upper-half-plane
argument, including the reciprocal-level slope of an ordinary eta root. -/
theorem ramanujan_e2_affine (a b z : ℂ)
    (upper : a * z + b ∈ upperHalfPlaneSet) :
    qDeriv (fun w => e2 (a * w + b)) z =
      a * (e2 (a * z + b) ^ 2 - e4 (a * z + b)) / 12 := by
  let u : UpperHalfPlane := ⟨a * z + b, upper⟩
  have regular : DifferentiableAt ℂ e2 (a * z + b) := by
    change DifferentiableAt ℂ (fun w => EisensteinSeries.E2 (UpperHalfPlane.ofComplex w)) (a * z + b)
    exact UpperHalfPlane.mdifferentiableAt_iff.mp (_root_.E2_mdifferentiable u)
  have ramanujan : qDeriv e2 (a * z + b) =
      (e2 (a * z + b) ^ 2 - e4 (a * z + b)) / 12 := by
    change (2 * (Real.pi : ℂ) * Complex.I)⁻¹ *
      deriv (fun w => EisensteinSeries.E2 (UpperHalfPlane.ofComplex w)) (a * z + b) = _
    simpa only [e2, e4, Derivative.normalizedDerivOfComplex, u,
      Pi.smul_apply, smul_eq_mul, Pi.sub_apply, Pi.pow_apply,
      Function.comp_def, div_eq_inv_mul, UpperHalfPlane.ofComplex_apply_of_im_pos upper] using
      congrFun Derivative.normalizedDerivOfComplex_E₂ u
  rw [q_deriv_affine e2 a b z regular, ramanujan]
  ring

noncomputable def affineEtaRatio (a b c d : ℂ) (s : Nat) (z : ℂ) : ℂ :=
  (ModularForm.eta (a * z + b) / ModularForm.eta (c * z + d)) ^ (2 * s)

theorem eta_affine_log_derivative (a b z : ℂ)
    (upper : a * z + b ∈ upperHalfPlaneSet) :
    logDeriv (fun w => ModularForm.eta (a * w + b)) z =
      a * ((Real.pi : ℂ) * Complex.I / 12) * e2 (a * z + b) := by
  have etaDerivative := differentiableAt_eta_of_mem_upperHalfPlaneSet upper
  have affineDerivative : DifferentiableAt ℂ (fun w : ℂ => a * w + b) z := by fun_prop
  change logDeriv (ModularForm.eta ∘ (fun w => a * w + b)) z = _
  rw [logDeriv_comp (g := fun w : ℂ => a * w + b) (x := z)
    etaDerivative affineDerivative]
  have etaLog : logDeriv ModularForm.eta (a * z + b) =
      ((Real.pi : ℂ) * Complex.I / 12) * e2 (a * z + b) := by
    simpa only [e2, UpperHalfPlane.ofComplex_apply_of_im_pos upper] using
      ModularForm.logDeriv_eta_eq_E2 (⟨a * z + b, upper⟩ : UpperHalfPlane)
  rw [etaLog]
  have derivative : deriv (fun w : ℂ => a * w + b) z = a := by
    simp
  rw [derivative]
  ring

theorem affine_eta_ratio_q_log_derivative (a b c d : ℂ) (s : Nat) (z : ℂ)
    (upperNumerator : a * z + b ∈ upperHalfPlaneSet)
    (upperDenominator : c * z + d ∈ upperHalfPlaneSet) :
    qLogDeriv (affineEtaRatio a b c d s) z =
      (s : ℂ) / 12 * (a * e2 (a * z + b) - c * e2 (c * z + d)) := by
  have affineNumerator : DifferentiableAt ℂ (fun w : ℂ => a * w + b) z := by fun_prop
  have affineDenominator : DifferentiableAt ℂ (fun w : ℂ => c * w + d) z := by fun_prop
  have numerator : DifferentiableAt ℂ (fun w => ModularForm.eta (a * w + b)) z :=
    DifferentiableAt.comp z (f := fun w : ℂ => a * w + b) (g := ModularForm.eta)
      (differentiableAt_eta_of_mem_upperHalfPlaneSet upperNumerator) affineNumerator
  have denominator : DifferentiableAt ℂ (fun w => ModularForm.eta (c * w + d)) z :=
    DifferentiableAt.comp z (f := fun w : ℂ => c * w + d) (g := ModularForm.eta)
      (differentiableAt_eta_of_mem_upperHalfPlaneSet upperDenominator) affineDenominator
  have numeratorNonzero := ModularForm.eta_ne_zero upperNumerator
  have denominatorNonzero := ModularForm.eta_ne_zero upperDenominator
  unfold qLogDeriv affineEtaRatio
  erw [logDeriv_fun_pow (numerator.div denominator denominatorNonzero) (2 * s),
    logDeriv_fun_div z numeratorNonzero denominatorNonzero numerator denominator,
    eta_affine_log_derivative a b z upperNumerator,
    eta_affine_log_derivative c d z upperDenominator]
  have piNonzero : (Real.pi : ℂ) ≠ 0 := by exact_mod_cast Real.pi_ne_zero
  push_cast
  field_simp [piNonzero, Complex.I_ne_zero]

noncomputable def ordinaryEta (ell r s : Nat) : ℂ → ℂ :=
  affineEtaRatio (1 / (ell : ℂ)) ((r : ℂ) / ell) 1 r s

noncomputable def exceptionalEta (ell s : Nat) (z : ℂ) : ℂ :=
  (ell : ℂ) ^ s * affineEtaRatio ell 0 1 0 s z

theorem ordinary_eta_eq_quotient (ell r s : Nat) (positive : 0 < ell) (z : ℂ) :
    ordinaryEta ell r s z =
      SEAEtaFricke.analyticEtaQuotient ((z + r) / ell) ell s := by
  have nonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast Nat.ne_of_gt positive
  unfold ordinaryEta affineEtaRatio SEAEtaFricke.analyticEtaQuotient
  have numerator : (1 / (ell : ℂ)) * z + (r : ℂ) / ell = (z + r) / ell := by ring
  have denominator : (1 : ℂ) * z + r = (ell : ℂ) * ((z + r) / ell) := by field_simp
  rw [numerator, denominator]

theorem exceptional_eta_eq_fricke (ell s : Nat) (positive : 0 < ell)
    (z : UpperHalfPlane) :
    exceptionalEta ell s z = SEAEtaFricke.analyticEtaQuotient
      (-1 / ((ell : ℂ) * z)) ell s := by
  rw [SEAEtaFricke.analytic_eta_quotient_fricke _ ell s positive z.2]
  simp only [exceptionalEta, affineEtaRatio, SEAEtaFricke.analyticEtaQuotient,
    add_zero, one_mul, div_eq_mul_inv]
  simp only [mul_inv_rev, inv_inv, ← inv_pow]

theorem e2_nat_shift (z : ℂ) (r : Nat) : e2 (z + r) = e2 z := by
  have periodic := EisensteinSeries.E2_periodic.nat_mul r z
  simpa only [Function.comp_apply, nsmul_eq_mul, mul_one, e2] using periodic

theorem ordinary_eta_q_log_derivative (ell r s : Nat) (positive : 0 < ell)
    (z : UpperHalfPlane) :
    qLogDeriv (ordinaryEta ell r s) z =
      (s : ℂ) / 12 * (e2 (((z : ℂ) + r) / ell) / ell - e2 z) := by
  have numerator : (1 / (ell : ℂ)) * (z : ℂ) + (r : ℂ) / ell = ((z : ℂ) + r) / ell := by ring
  have upperNumerator : (1 / (ell : ℂ)) * (z : ℂ) + (r : ℂ) / ell ∈ upperHalfPlaneSet := by
    have positiveReal : (0 : ℝ) < ell := by exact_mod_cast positive
    rw [numerator]
    simpa using div_pos z.coe_im_pos positiveReal
  have upperDenominator : (1 : ℂ) * (z : ℂ) + r ∈ upperHalfPlaneSet := by
    simpa using z.coe_im_pos
  have formula := affine_eta_ratio_q_log_derivative
    (1 / (ell : ℂ)) ((r : ℂ) / ell) 1 r s z upperNumerator upperDenominator
  change qLogDeriv (affineEtaRatio (1 / (ell : ℂ)) ((r : ℂ) / ell) 1 r s) z = _
  rw [formula, numerator, one_mul, e2_nat_shift]
  simp only [div_eq_inv_mul, mul_one, one_mul]

theorem exceptional_eta_q_log_derivative (ell s : Nat) (positive : 0 < ell)
    (z : UpperHalfPlane) :
    qLogDeriv (exceptionalEta ell s) z =
      (s : ℂ) / 12 * ((ell : ℂ) * e2 ((ell : ℂ) * z) - e2 z) := by
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast Nat.ne_of_gt positive
  unfold qLogDeriv exceptionalEta
  rw [logDeriv_const_mul _ _ (pow_ne_zero s ellNonzero)]
  have numerator : (ell : ℂ) * (z : ℂ) + 0 ∈ upperHalfPlaneSet :=
    by simpa only [add_zero] using SEAEtaFricke.scaled_upper (z : ℂ) ell positive z.2
  have denominator : (1 : ℂ) * (z : ℂ) + 0 ∈ upperHalfPlaneSet := by simpa using z.2
  simpa only [qLogDeriv, add_zero, one_mul] using
    affine_eta_ratio_q_log_derivative ell 0 1 0 s z numerator denominator

noncomputable def complexConjugate (ell : Nat) (index : Option (Fin ell)) : ℂ → ℂ :=
  match index with
  | none => exceptionalEta ell (SEAEtaParameters.sourceS ell)
  | some r => ordinaryEta ell r.val (SEAEtaParameters.sourceS ell)

noncomputable def targetE2 (ell : Nat) (index : Option (Fin ell)) (z : ℂ) : ℂ :=
  match index with
  | none => (ell : ℂ) ^ 2 * e2 ((ell : ℂ) * z)
  | some r => e2 ((z + r.val) / ell)

theorem complex_conjugate_agrees (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : UpperHalfPlane) :
    complexConjugate ell index z = SEAEtaAnalyticNorm.conjugate ell z index := by
  cases index with
  | none => exact exceptional_eta_eq_fricke ell _ (NeZero.pos ell) z
  | some r => exact ordinary_eta_eq_quotient ell r.val _ (NeZero.pos ell) z

theorem conjugate_q_log_derivative (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : UpperHalfPlane) :
    qLogDeriv (complexConjugate ell index) z =
      (SEAEtaParameters.sourceS ell : ℂ) / 12 * (targetE2 ell index z / ell - e2 z) := by
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (NeZero.ne ell)
  cases index with
  | none =>
    rw [complexConjugate, exceptional_eta_q_log_derivative ell _ (NeZero.pos ell) z]
    unfold targetE2
    field_simp [ellNonzero]
  | some r => exact ordinary_eta_q_log_derivative ell r.val _ (NeZero.pos ell) z

/-- This is the analytic E2 difference recovered by the guarded source
formula from the eta logarithmic derivative, in both conjugate branches. -/
theorem source_e2_difference (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : UpperHalfPlane) :
    -(12 : ℂ) / (SEAEtaParameters.sourceS ell : ℂ) *
      qLogDeriv (complexConjugate ell index) z = e2 z - targetE2 ell index z / ell := by
  have sNonzero : (SEAEtaParameters.sourceS ell : ℂ) ≠ 0 := by
    exact_mod_cast Nat.ne_of_gt (SEAEtaParameters.source_s_positive ell)
  rw [conjugate_q_log_derivative]
  field_simp [sNonzero]
  ring

end Cryptopals.SEAEtaLogDerivative59
