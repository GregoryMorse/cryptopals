import SEAEtaModularDerivatives59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The actual ordinary and Fricke fourth-weight target forms, obtained
from the derivative of the actual E2 difference. This is characteristic
zero; integral reduction is a separate obligation. -/
namespace Cryptopals.SEAEtaActualFourthTarget59

open Complex UpperHalfPlane SEAEtaLogDerivative59 SEAEtaModularDerivatives59

noncomputable def targetE4 (ell : Nat) (index : Option (Fin ell)) (z : ℂ) : ℂ :=
  match index with
  | none => (ell : ℂ) ^ 4 * e4 ((ell : ℂ) * z)
  | some r => e4 ((z + r.val) / ell)

noncomputable def difference (ell : Nat) (index : Option (Fin ell)) (z : ℂ) : ℂ :=
  e2 z - targetE2 ell index z / ell

theorem target_e2_regular (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    DifferentiableAt ℂ (targetE2 ell index) z := by
  have positive : (0 : ℝ) < ell := by exact_mod_cast NeZero.pos ell
  cases index with
  | none =>
    have scaled : (ell : ℂ) * z ∈ upperHalfPlaneSet :=
      SEAEtaFricke.scaled_upper z ell (NeZero.pos ell) upper
    exact (DifferentiableAt.comp z (f := fun w : ℂ => (ell : ℂ) * w)
      (g := e2) (e2_regular _ scaled) (by fun_prop)).const_mul _
  | some r =>
    have shifted : (z + r.val) / ell ∈ upperHalfPlaneSet := by
      simpa using div_pos upper positive
    exact DifferentiableAt.comp z (f := fun w : ℂ => (w + r.val) / ell)
      (g := e2) (e2_regular _ shifted) (by fun_prop)

theorem target_e2_q_derivative (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    qDeriv (targetE2 ell index) z =
      (targetE2 ell index z ^ 2 - targetE4 ell index z) / (12 * ell) := by
  have nonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  have positive : (0 : ℝ) < ell := by exact_mod_cast NeZero.pos ell
  cases index with
  | none =>
    have scaled : (ell : ℂ) * z + 0 ∈ upperHalfPlaneSet := by
      simpa using SEAEtaFricke.scaled_upper z ell (NeZero.pos ell) upper
    have regular : DifferentiableAt ℂ (fun w : ℂ => e2 ((ell : ℂ) * w + 0)) z :=
      DifferentiableAt.comp z (f := fun w : ℂ => (ell : ℂ) * w + 0)
        (g := e2) (e2_regular _ scaled) (by fun_prop)
    have affine := ramanujan_e2_affine (ell : ℂ) 0 z scaled
    simp only [add_zero] at affine regular
    change (2 * (Real.pi : ℂ) * Complex.I)⁻¹ * deriv
      (fun w => (ell : ℂ) ^ 2 * e2 ((ell : ℂ) * w)) z = _
    rw [(regular.hasDerivAt.const_mul ((ell : ℂ) ^ 2)).deriv]
    calc
      _ = (ell : ℂ) ^ 2 * qDeriv (fun w => e2 ((ell : ℂ) * w)) z := by
        unfold qDeriv
        ring
      _ = _ := by
        rw [affine]
        dsimp only [targetE2, targetE4]
        field_simp [nonzero]
  | some r =>
    have shifted : (1 / (ell : ℂ)) * z + r.val / ell ∈ upperHalfPlaneSet := by
      have identity : (1 / (ell : ℂ)) * z + r.val / ell = (z + r.val) / ell := by ring
      rw [identity]
      simpa using div_pos upper positive
    have affine := ramanujan_e2_affine (1 / (ell : ℂ)) (r.val / ell) z shifted
    have identity : (fun w : ℂ => (1 / (ell : ℂ)) * w + r.val / ell) =
        (fun w : ℂ => (w + (r.val : ℂ)) / (ell : ℂ)) := by funext w; ring
    have expanded : (fun w : ℂ => e2 ((1 / (ell : ℂ)) * w + r.val / ell)) =
        (fun w : ℂ => e2 ((w + (r.val : ℂ)) / ell)) :=
      congrArg (fun f : ℂ → ℂ => e2 ∘ f) identity
    have point : (1 / (ell : ℂ)) * z + r.val / ell =
        (z + (r.val : ℂ)) / ell := congrFun identity z
    rw [expanded, point] at affine
    dsimp only [targetE2, targetE4]
    change qDeriv (fun w : ℂ => e2 ((w + (r.val : ℂ)) / ell)) z = _
    rw [affine]
    ring

theorem difference_regular (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    DifferentiableAt ℂ (difference ell index) z :=
  (e2_regular z upper).sub ((target_e2_regular ell index z upper).div_const ell)

theorem difference_q_derivative (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    qDeriv (difference ell index) z = (e2 z ^ 2 - e4 z) / 12 -
      (targetE2 ell index z ^ 2 - targetE4 ell index z) / (12 * (ell : ℂ) ^ 2) := by
  have h2 := (e2_regular z upper).hasDerivAt
  have ht := (target_e2_regular ell index z upper).hasDerivAt
  have derivative := (h2.fun_sub (ht.div_const ell)).deriv
  change (2 * (Real.pi : ℂ) * Complex.I)⁻¹ * deriv
    (fun w => e2 w - targetE2 ell index w / ell) z = _
  rw [derivative]
  have source : qDeriv e2 z = (e2 z ^ 2 - e4 z) / 12 := by
    simpa using ramanujan_e2_affine 1 0 z (by simpa using upper)
  calc
    _ = qDeriv e2 z - qDeriv (targetE2 ell index) z / ell := by unfold qDeriv; ring
    _ = _ := by rw [source, target_e2_q_derivative ell index z upper]; ring

noncomputable def ratio (ell : Nat) (index : Option (Fin ell)) (z : ℂ) : ℂ :=
  e6 z / (e4 z * difference ell index z)

theorem ratio_q_derivative (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet)
    (fourNonzero : e4 z ≠ 0) (differenceNonzero : difference ell index z ≠ 0) :
    qDeriv (ratio ell index) z =
      SEAEtaTargetAlgebra59.ratioDerivative (e2 z) (e4 z) (e6 z)
        (difference ell index z) (qDeriv (difference ell index) z) := by
  have numerator := (e6_regular z upper).hasDerivAt
  have denominator := (e4_regular z upper).hasDerivAt.fun_mul
    (difference_regular ell index z upper).hasDerivAt
  change (2 * (Real.pi : ℂ) * Complex.I)⁻¹ * deriv
    (fun w => e6 w / (e4 w * difference ell index w)) z = _
  rw [(numerator.fun_div denominator (mul_ne_zero fourNonzero differenceNonzero)).deriv]
  calc
    _ = (qDeriv e6 z * (e4 z * difference ell index z) -
        e6 z * (qDeriv e4 z * difference ell index z +
          e4 z * qDeriv (difference ell index) z)) /
            (e4 z * difference ell index z) ^ 2 := by unfold qDeriv; ring
    _ = _ := by
      rw [ramanujan_e4 z upper, ramanujan_e6 z upper]
      rfl

/-- The host's fourth-weight expression with the derivative of the actual
Ramanujan ratio, not an independently supplied derivative value. -/
theorem actual_fourth_target (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet)
    (fourNonzero : e4 z ≠ 0) (sixNonzero : e6 z ≠ 0)
    (differenceNonzero : difference ell index z ≠ 0) :
    (e4 z - difference ell index z *
      (12 * qDeriv (ratio ell index) z / ratio ell index z +
        6 * e4 z ^ 2 / e6 z - 4 * e6 z / e4 z) +
        difference ell index z ^ 2) / (ell : ℂ) ^ 2 =
      targetE4 ell index z / (ell : ℂ) ^ 4 := by
  rw [ratio_q_derivative ell index z upper fourNonzero differenceNonzero,
    difference_q_derivative ell index z upper]
  exact SEAEtaTargetAlgebra59.fourth_target_correct
    (e2 z) (e4 z) (e6 z) (targetE2 ell index z) (targetE4 ell index z) ell
    fourNonzero sixNonzero (by exact_mod_cast NeZero.ne ell) differenceNonzero

end Cryptopals.SEAEtaActualFourthTarget59
