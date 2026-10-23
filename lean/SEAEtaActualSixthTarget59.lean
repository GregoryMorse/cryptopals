import SEAEtaImplicitSource59
import SEAEtaReciprocalRoot59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Exact sixth-weight sign and level normalization in the guarded dual
relation branch. The reciprocal root relation is proved from the finite
generator, and is differentiated on the actual target parameter. -/
namespace Cryptopals.SEAEtaActualSixthTarget59

open Complex UpperHalfPlane Filter MvPolynomial
open SEAEtaLogDerivative59 SEAEtaPartialCalculus59 SEAEtaModularDerivatives59
open SEAEtaActualFourthTarget59 SEAEtaImplicitSource59 SEAEtaReciprocalRoot59
open scoped Topology

noncomputable def targetE6 (ell : Nat) (index : Option (Fin ell)) (z : ℂ) : ℂ :=
  match index with
  | none => (ell : ℂ) ^ 6 * e6 ((ell : ℂ) * z)
  | some r => e6 ((z + r.val) / ell)

noncomputable def targetDelta (ell : Nat) (index : Option (Fin ell)) (z : ℂ) : ℂ :=
  match index with
  | none => (ell : ℂ) ^ 12 * delta ((ell : ℂ) * z)
  | some r => delta ((z + r.val) / ell)

noncomputable def targetJ (ell : Nat) (index : Option (Fin ell)) (z : ℂ) : ℂ :=
  match index with
  | none => jFunction ((ell : ℂ) * z)
  | some r => jFunction ((z + r.val) / ell)

theorem target_j_parameter (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : UpperHalfPlane) :
    targetJ ell index z = jFunction (targetParameter ell index z) := by
  cases index <;> rfl

theorem target_delta_nonzero (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    targetDelta ell index z ≠ 0 := by
  have positive : (0 : ℝ) < ell := by exact_mod_cast NeZero.pos ell
  cases index with
  | none =>
    change (ell : ℂ) ^ 12 * delta ((ell : ℂ) * z) ≠ 0
    exact mul_ne_zero (pow_ne_zero _ (by exact_mod_cast NeZero.ne ell))
      (delta_nonzero _ (SEAEtaFricke.scaled_upper z ell (NeZero.pos ell) upper))
  | some r =>
    apply delta_nonzero
    simpa using div_pos upper positive

theorem target_j_ratio (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) :
    targetJ ell index z = targetE4 ell index z ^ 3 / targetDelta ell index z := by
  have nonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  cases index with
  | none =>
    dsimp [targetJ, targetE4, targetDelta, jFunction]
    rw [mul_pow]
    simp only [← pow_mul, show 4 * 3 = 12 from rfl]
    exact (mul_div_mul_left _ _ (pow_ne_zero 12 nonzero)).symm
  | some r => rfl

theorem target_j_regular (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    DifferentiableAt ℂ (targetJ ell index) z := by
  have positive : (0 : ℝ) < ell := by exact_mod_cast NeZero.pos ell
  cases index with
  | none =>
    exact DifferentiableAt.comp z (f := fun w : ℂ => (ell : ℂ) * w)
      (g := jFunction) (j_regular _ (SEAEtaFricke.scaled_upper z ell (NeZero.pos ell) upper))
      (by fun_prop)
  | some r =>
    have shifted : (z + r.val) / ell ∈ upperHalfPlaneSet := by
      simpa using div_pos upper positive
    exact DifferentiableAt.comp z (f := fun w : ℂ => (w + r.val) / ell)
      (g := jFunction) (j_regular _ shifted) (by fun_prop)

theorem target_j_q_derivative (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    qDeriv (targetJ ell index) z =
      -targetE4 ell index z ^ 2 * targetE6 ell index z /
        ((ell : ℂ) * targetDelta ell index z) := by
  have nonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  have positive : (0 : ℝ) < ell := by exact_mod_cast NeZero.pos ell
  cases index with
  | none =>
    have scaled := SEAEtaFricke.scaled_upper z ell (NeZero.pos ell) upper
    have affine := q_deriv_affine jFunction ell 0 z (j_regular _ (by simpa using scaled))
    simp only [add_zero] at affine
    change qDeriv (fun w => jFunction ((ell : ℂ) * w)) z = _
    rw [affine, j_q_derivative _ scaled]
    dsimp only [targetE4, targetE6, targetDelta]
    field_simp [nonzero, delta_nonzero _ scaled]
  | some r =>
    have shifted : (z + r.val) / ell ∈ upperHalfPlaneSet := by
      simpa using div_pos upper positive
    have identity : ∀ w : ℂ, (1 / (ell : ℂ)) * w + r.val / ell =
        (w + (r.val : ℂ)) / ell := by intro w; ring
    have affine := q_deriv_affine jFunction (1 / (ell : ℂ)) (r.val / ell) z
      (j_regular _ (by simpa only [identity] using shifted))
    simp only [identity] at affine
    change qDeriv (fun w : ℂ => jFunction ((w + r.val) / ell)) z = _
    rw [affine, j_q_derivative _ shifted]
    dsimp only [targetE4, targetE6, targetDelta]
    ring

theorem reciprocal_q_derivative (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    qDeriv (reciprocal ell index) z =
      (SEAEtaParameters.sourceS ell : ℂ) / 12 * difference ell index z *
        reciprocal ell index z := by
  have h := conjugate_regular_and_nonzero ell index z upper
  change (2 * (Real.pi : ℂ) * Complex.I)⁻¹ * deriv
    (fun w => (ell : ℂ) ^ SEAEtaParameters.sourceS ell / complexConjugate ell index w) z = _
  rw [((hasDerivAt_const z ((ell : ℂ) ^ SEAEtaParameters.sourceS ell)).fun_div
    h.1.hasDerivAt h.2).deriv]
  calc
    _ = -(ell : ℂ) ^ SEAEtaParameters.sourceS ell *
        qDeriv (complexConjugate ell index) z / complexConjugate ell index z ^ 2 := by
      unfold qDeriv
      ring
    _ = _ := by
      rw [conjugate_q_derivative ell index z upper]
      unfold reciprocal
      field_simp [h.2]

theorem dual_j_partial_derivative (zeta : ℂˣ) (ell verificationTerms : Nat)
    [NeZero ell] (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet)
    (guard : value (pderiv 1 (SEAEtaGeneratedRelation59.relation zeta ell verificationTerms))
      (reciprocal ell index z) (targetJ ell index z) ≠ 0) :
    let P := SEAEtaGeneratedRelation59.relation zeta ell verificationTerms;
    -qDeriv (reciprocal ell index) z *
        value (pderiv 0 P) (reciprocal ell index z) (targetJ ell index z) /
          ((ell : ℂ) * value (pderiv 1 P) (reciprocal ell index z) (targetJ ell index z)) =
      qDeriv (targetJ ell index) z / ell := by
  let P := SEAEtaGeneratedRelation59.relation zeta ell verificationTerms
  change -qDeriv (reciprocal ell index) z *
      value (pderiv 0 P) (reciprocal ell index z) (targetJ ell index z) /
        ((ell : ℂ) * value (pderiv 1 P) (reciprocal ell index z) (targetJ ell index z)) = _
  have locallyZero : (fun w : ℂ => value P (reciprocal ell index w)
      (targetJ ell index w)) =ᶠ[𝓝 z] (fun _ => 0) := by
    filter_upwards [isOpen_upperHalfPlaneSet.mem_nhds upper] with w hw
    rw [target_j_parameter ell index (⟨w, hw⟩ : UpperHalfPlane)]
    exact reciprocal_is_generated_root zeta ell verificationTerms prime primitive
      index (⟨w, hw⟩ : UpperHalfPlane)
  have hg := conjugate_regular_and_nonzero ell index z upper
  have hf : DifferentiableAt ℂ (reciprocal ell index) z :=
    ((hasDerivAt_const z ((ell : ℂ) ^ SEAEtaParameters.sourceS ell)).fun_div
      hg.1.hasDerivAt hg.2).differentiableAt
  have derivative := value_q_derivative P hf (target_j_regular ell index z upper)
  have zeroDerivative : qDeriv (fun w => value P (reciprocal ell index w)
      (targetJ ell index w)) z = 0 := by
    unfold qDeriv
    rw [locallyZero.deriv_eq, deriv_const]
    ring
  rw [zeroDerivative] at derivative
  have nonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  apply (div_eq_iff (mul_ne_zero nonzero guard)).mpr
  field_simp [nonzero]
  dsimp only [P] at derivative ⊢
  linear_combination (norm := ring_nf) derivative

theorem generated_sixth_target (zeta : ℂˣ) (ell verificationTerms : Nat)
    [NeZero ell] (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet)
    (fourNonzero : targetE4 ell index z ≠ 0)
    (guard : value (pderiv 1 (SEAEtaGeneratedRelation59.relation zeta ell verificationTerms))
      (reciprocal ell index z) (targetJ ell index z) ≠ 0) :
    let P := SEAEtaGeneratedRelation59.relation zeta ell verificationTerms;
    -(targetE4 ell index z / (ell : ℂ) ^ 4) *
      (-qDeriv (reciprocal ell index) z *
        value (pderiv 0 P) (reciprocal ell index z) (targetJ ell index z) /
          ((ell : ℂ) * value (pderiv 1 P) (reciprocal ell index z) (targetJ ell index z))) /
      targetJ ell index z = targetE6 ell index z / (ell : ℂ) ^ 6 := by
  dsimp only
  rw [dual_j_partial_derivative zeta ell verificationTerms prime primitive index z upper guard,
    target_j_q_derivative ell index z upper, target_j_ratio ell index z]
  have nonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  field_simp [nonzero, fourNonzero, target_delta_nonzero ell index z upper]

/-- The same endpoint with the reciprocal derivative replaced by the
source's explicit f_dot expression. -/
theorem generated_source_sixth_target (zeta : ℂˣ) (ell verificationTerms : Nat)
    [NeZero ell] (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : ℂ) (upper : z ∈ upperHalfPlaneSet)
    (fourNonzero : targetE4 ell index z ≠ 0)
    (guard : value (pderiv 1 (SEAEtaGeneratedRelation59.relation zeta ell verificationTerms))
      (reciprocal ell index z) (targetJ ell index z) ≠ 0) :
    let P := SEAEtaGeneratedRelation59.relation zeta ell verificationTerms;
    -(targetE4 ell index z / (ell : ℂ) ^ 4) *
      (-((SEAEtaParameters.sourceS ell : ℂ) / 12 * difference ell index z *
          reciprocal ell index z) *
        value (pderiv 0 P) (reciprocal ell index z) (targetJ ell index z) /
          ((ell : ℂ) * value (pderiv 1 P) (reciprocal ell index z) (targetJ ell index z))) /
      targetJ ell index z = targetE6 ell index z / (ell : ℂ) ^ 6 := by
  dsimp only
  rw [← reciprocal_q_derivative ell index z upper]
  exact generated_sixth_target zeta ell verificationTerms prime primitive
    index z upper fourNonzero guard

end Cryptopals.SEAEtaActualSixthTarget59
