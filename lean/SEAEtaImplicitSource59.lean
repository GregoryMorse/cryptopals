import SEAEtaGeneratedRelation59
import SEAEtaActualFourthTarget59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Differentiate the computed eta relation itself. The source weighted-
partial E0 function equals the actual Ramanujan ratio on its guarded
domain. Local equality therefore identifies their derivatives as well. -/
namespace Cryptopals.SEAEtaImplicitSource59

open Complex UpperHalfPlane Filter MvPolynomial
open SEAEtaLogDerivative59 SEAEtaPartialCalculus59 SEAEtaModularDerivatives59
open SEAEtaActualFourthTarget59
open scoped Topology

theorem affine_eta_ratio_regular (a b c d : ℂ) (s : Nat) (z : ℂ)
    (upperNumerator : a * z + b ∈ upperHalfPlaneSet)
    (upperDenominator : c * z + d ∈ upperHalfPlaneSet) :
    DifferentiableAt ℂ (affineEtaRatio a b c d s) z := by
  have hn := DifferentiableAt.comp z (f := fun w : ℂ => a * w + b)
    (g := ModularForm.eta)
    (ModularForm.differentiableAt_eta_of_mem_upperHalfPlaneSet upperNumerator)
    (by fun_prop)
  have hd := DifferentiableAt.comp z (f := fun w : ℂ => c * w + d)
    (g := ModularForm.eta)
    (ModularForm.differentiableAt_eta_of_mem_upperHalfPlaneSet upperDenominator)
    (by fun_prop)
  exact (hn.div hd (ModularForm.eta_ne_zero upperDenominator)).pow (2 * s)

theorem affine_eta_ratio_nonzero (a b c d : ℂ) (s : Nat) (z : ℂ)
    (upperNumerator : a * z + b ∈ upperHalfPlaneSet)
    (upperDenominator : c * z + d ∈ upperHalfPlaneSet) :
    affineEtaRatio a b c d s z ≠ 0 :=
  pow_ne_zero _ (div_ne_zero (ModularForm.eta_ne_zero upperNumerator)
    (ModularForm.eta_ne_zero upperDenominator))

theorem conjugate_regular_and_nonzero (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    DifferentiableAt ℂ (complexConjugate ell index) z ∧
      complexConjugate ell index z ≠ 0 := by
  have positive : (0 : ℝ) < ell := by exact_mod_cast NeZero.pos ell
  have nonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  cases index with
  | none =>
    have hn : (ell : ℂ) * z + 0 ∈ upperHalfPlaneSet := by
      simpa using SEAEtaFricke.scaled_upper z ell (NeZero.pos ell) upper
    have hd : (1 : ℂ) * z + 0 ∈ upperHalfPlaneSet := by simpa using upper
    exact ⟨(affine_eta_ratio_regular ell 0 1 0 _ z hn hd).const_mul _,
      mul_ne_zero (pow_ne_zero _ nonzero) (affine_eta_ratio_nonzero ell 0 1 0 _ z hn hd)⟩
  | some r =>
    have hn : (1 / (ell : ℂ)) * z + (r.val : ℂ) / ell ∈ upperHalfPlaneSet := by
      have identity : (1 / (ell : ℂ)) * z + (r.val : ℂ) / ell =
          (z + (r.val : ℂ)) / ell := by ring
      rw [identity]
      simpa using div_pos upper positive
    have hd : (1 : ℂ) * z + r.val ∈ upperHalfPlaneSet := by simpa using upper
    exact ⟨affine_eta_ratio_regular _ _ _ _ _ z hn hd,
      affine_eta_ratio_nonzero _ _ _ _ _ z hn hd⟩

theorem conjugate_q_derivative (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    qDeriv (complexConjugate ell index) z =
      -(SEAEtaParameters.sourceS ell : ℂ) / 12 * difference ell index z *
        complexConjugate ell index z := by
  have nonzero := (conjugate_regular_and_nonzero ell index z upper).2
  calc
    _ = qLogDeriv (complexConjugate ell index) z * complexConjugate ell index z := by
      unfold qDeriv qLogDeriv logDeriv
      simp only [Pi.div_apply]
      field_simp [nonzero]
    _ = _ := by
      rw [conjugate_q_log_derivative ell index (⟨z, upper⟩ : UpperHalfPlane)]
      unfold difference
      ring

theorem implicit_derivative_zero (P : MvPolynomial (Fin 2) ℂ)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w) = 0)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    value (pderiv 0 P) (complexConjugate ell index z) (jFunction z) *
        (-(SEAEtaParameters.sourceS ell : ℂ) / 12 * difference ell index z *
          complexConjugate ell index z) +
      value (pderiv 1 P) (complexConjugate ell index z) (jFunction z) *
        (-e4 z ^ 2 * e6 z / delta z) = 0 := by
  have locallyZero : (fun w : ℂ => value P (complexConjugate ell index w)
      (jFunction w)) =ᶠ[𝓝 z] (fun _ => 0) := by
    filter_upwards [isOpen_upperHalfPlaneSet.mem_nhds upper] with w hw
    exact relationZero (⟨w, hw⟩ : UpperHalfPlane)
  have derivative := value_q_derivative P
    (conjugate_regular_and_nonzero ell index z upper).1 (j_regular z upper)
  have zeroDerivative : qDeriv (fun w => value P (complexConjugate ell index w)
      (jFunction w)) z = 0 := by
    unfold qDeriv
    rw [locallyZero.deriv_eq, deriv_const]
    ring
  rw [zeroDerivative, conjugate_q_derivative ell index z upper,
    j_q_derivative z upper] at derivative
  exact derivative.symm

theorem source_e0_eq_actual_ratio (P : MvPolynomial (Fin 2) ℂ)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w) = 0)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet)
    (fourNonzero : e4 z ≠ 0)
    (differenceNonzero : difference ell index z ≠ 0)
    (djNonzero : weightedY P (complexConjugate ell index) jFunction z ≠ 0) :
    sourceE0 P (SEAEtaParameters.sourceS ell) (complexConjugate ell index) jFunction z =
      ratio ell index z := by
  have h := implicit_derivative_zero P ell index relationZero z upper
  have deltaNonzero := delta_nonzero z upper
  have cross : -(SEAEtaParameters.sourceS ell : ℂ) *
        weightedX P (complexConjugate ell index) jFunction z *
          (e4 z * difference ell index z) =
      12 * weightedY P (complexConjugate ell index) jFunction z * e6 z := by
    simp only [weightedX, weightedY, jFunction] at h ⊢
    field_simp [deltaNonzero] at h ⊢
    linear_combination (norm := ring_nf) h
  unfold sourceE0 ratio
  apply (div_eq_div_iff (mul_ne_zero (by norm_num) djNonzero)
    (mul_ne_zero fourNonzero differenceNonzero)).mpr
  linear_combination cross

theorem difference_nonzero_of_source_guards (P : MvPolynomial (Fin 2) ℂ)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w) = 0)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet)
    (fourNonzero : e4 z ≠ 0) (sixNonzero : e6 z ≠ 0)
    (djNonzero : weightedY P (complexConjugate ell index) jFunction z ≠ 0) :
    difference ell index z ≠ 0 := by
  intro zeroDifference
  have h := implicit_derivative_zero P ell index relationZero z upper
  rw [zeroDifference] at h
  simp only [mul_zero, zero_mul, zero_add] at h
  have factorNonzero : -e4 z ^ 2 * e6 z / delta z ≠ 0 :=
    div_ne_zero (mul_ne_zero (neg_ne_zero.mpr (pow_ne_zero 2 fourNonzero)) sixNonzero)
      (delta_nonzero z upper)
  have partialZero := (mul_eq_zero.mp h).resolve_right factorNonzero
  apply djNonzero
  unfold weightedY
  rw [partialZero, mul_zero]

theorem source_e0_derivative_eq_actual_ratio (P : MvPolynomial (Fin 2) ℂ)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w) = 0)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet)
    (fourNonzero : e4 z ≠ 0)
    (differenceNonzero : difference ell index z ≠ 0)
    (djNonzero : weightedY P (complexConjugate ell index) jFunction z ≠ 0) :
    qDeriv (sourceE0 P (SEAEtaParameters.sourceS ell)
      (complexConjugate ell index) jFunction) z = qDeriv (ratio ell index) z := by
  have hconjugate := (conjugate_regular_and_nonzero ell index z upper).1
  have hj := j_regular z upper
  have hdj : DifferentiableAt ℂ
      (weightedY P (complexConjugate ell index) jFunction) z :=
    (hj.hasDerivAt.fun_mul
      (value_hasDerivAt (pderiv 1 P) hconjugate.hasDerivAt hj.hasDerivAt)).differentiableAt
  have locallyEqual : sourceE0 P (SEAEtaParameters.sourceS ell)
      (complexConjugate ell index) jFunction =ᶠ[𝓝 z] ratio ell index := by
    filter_upwards [isOpen_upperHalfPlaneSet.mem_nhds upper,
      (e4_regular z upper).continuousAt.eventually_ne fourNonzero,
      (difference_regular ell index z upper).continuousAt.eventually_ne differenceNonzero,
      hdj.continuousAt.eventually_ne djNonzero] with w hw h4 hd hj
    exact source_e0_eq_actual_ratio P ell index relationZero w hw h4 hd hj
  unfold qDeriv
  rw [locallyEqual.deriv_eq]

theorem source_e2_recovered (P : MvPolynomial (Fin 2) ℂ)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w) = 0)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet)
    (fourNonzero : e4 z ≠ 0)
    (differenceNonzero : difference ell index z ≠ 0)
    (dgNonzero : weightedX P (complexConjugate ell index) jFunction z ≠ 0)
    (djNonzero : weightedY P (complexConjugate ell index) jFunction z ≠ 0) :
    -12 * e6 z * weightedY P (complexConjugate ell index) jFunction z /
      ((SEAEtaParameters.sourceS ell : ℂ) * e4 z *
        weightedX P (complexConjugate ell index) jFunction z) = difference ell index z := by
  have sNonzero : (SEAEtaParameters.sourceS ell : ℂ) ≠ 0 := by
    exact_mod_cast Nat.ne_of_gt (SEAEtaParameters.source_s_positive ell)
  have equality := source_e0_eq_actual_ratio P ell index relationZero z upper
    fourNonzero differenceNonzero djNonzero
  unfold sourceE0 ratio at equality
  have cross := (div_eq_div_iff (mul_ne_zero (by norm_num) djNonzero)
    (mul_ne_zero fourNonzero differenceNonzero)).mp equality
  apply (div_eq_iff (mul_ne_zero (mul_ne_zero sNonzero fourNonzero) dgNonzero)).mpr
  linear_combination (norm := ring_nf) cross

theorem source_fourth_target (P : MvPolynomial (Fin 2) ℂ)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w) = 0)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet)
    (fourNonzero : e4 z ≠ 0) (sixNonzero : e6 z ≠ 0)
    (differenceNonzero : difference ell index z ≠ 0)
    (djNonzero : weightedY P (complexConjugate ell index) jFunction z ≠ 0) :
    (e4 z - difference ell index z *
      (12 * qDeriv (sourceE0 P (SEAEtaParameters.sourceS ell)
          (complexConjugate ell index) jFunction) z /
        sourceE0 P (SEAEtaParameters.sourceS ell) (complexConjugate ell index) jFunction z +
        6 * e4 z ^ 2 / e6 z - 4 * e6 z / e4 z) + difference ell index z ^ 2) /
      (ell : ℂ) ^ 2 = targetE4 ell index z / (ell : ℂ) ^ 4 := by
  rw [source_e0_derivative_eq_actual_ratio P ell index relationZero z upper
    fourNonzero differenceNonzero djNonzero,
    source_e0_eq_actual_ratio P ell index relationZero z upper
      fourNonzero differenceNonzero djNonzero]
  exact actual_fourth_target ell index z upper fourNonzero sixNonzero differenceNonzero

/-- Here the relation is computed from the finite generator. There is no
unproved relation/root or modular-derivative premise. -/
theorem generated_source_fourth_target (zeta : ℂˣ) (ell verificationTerms : Nat)
    [NeZero ell] (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet)
    (fourNonzero : e4 z ≠ 0) (sixNonzero : e6 z ≠ 0)
    (djNonzero : weightedY (SEAEtaGeneratedRelation59.relation zeta ell verificationTerms)
      (complexConjugate ell index) jFunction z ≠ 0) :
    let P := SEAEtaGeneratedRelation59.relation zeta ell verificationTerms
    (e4 z - difference ell index z *
      (12 * qDeriv (sourceE0 P (SEAEtaParameters.sourceS ell)
          (complexConjugate ell index) jFunction) z /
        sourceE0 P (SEAEtaParameters.sourceS ell) (complexConjugate ell index) jFunction z +
        6 * e4 z ^ 2 / e6 z - 4 * e6 z / e4 z) + difference ell index z ^ 2) /
      (ell : ℂ) ^ 2 = targetE4 ell index z / (ell : ℂ) ^ 4 := by
  have relationZero := SEAEtaGeneratedRelation59.actual_conjugate_is_generated_root
    zeta ell verificationTerms prime primitive index
  exact source_fourth_target _ ell index relationZero z upper fourNonzero sixNonzero
    (difference_nonzero_of_source_guards _ ell index relationZero z upper
      fourNonzero sixNonzero djNonzero) djNonzero

end Cryptopals.SEAEtaImplicitSource59
