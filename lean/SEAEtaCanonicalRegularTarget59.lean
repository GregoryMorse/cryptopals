import SEAEtaRegularFourthAnalytic59
import SEAEtaCanonicalConnection59
import SEAEtaTargetFourthDerivative59

set_option autoImplicit false
set_option maxHeartbeats 2200000

/-! Both signed target forms in canonical source coordinates. The sixth
target is obtained by differentiating the regular fourth target, so neither
dj, the E2 difference, a target form nor a dual partial is inverted. -/
namespace Cryptopals.SEAEtaCanonicalRegularTarget59

open Complex UpperHalfPlane MvPolynomial Filter
open SEAEtaLogDerivative59 SEAEtaModularDerivatives59 SEAEtaPartialCalculus59
open SEAEtaImplicitSource59 SEAEtaActualFourthTarget59 SEAEtaActualSixthTarget59
open SEAEtaCanonicalConnection59 SEAEtaTargetFourthDerivative59
open scoped Topology

noncomputable def fourth (P : MvPolynomial (Fin 2) Complex) (ell : Nat)
    (index : Option (Fin ell)) (z : Complex) : Complex :=
  SEAEtaRegularFourth59.fourth (scale z^2*e4 z) (scale z^3*e6 z)
    (SEAEtaParameters.sourceS ell)
    (weightedX P (complexConjugate ell index) jFunction z)
    (weightedY P (complexConjugate ell index) jFunction z)
    (scale z*qDeriv (weightedX P (complexConjugate ell index) jFunction) z)
    (scale z*qDeriv (weightedY P (complexConjugate ell index) jFunction) z) ell

noncomputable def sixth (P : MvPolynomial (Fin 2) Complex) (ell : Nat)
    (index : Option (Fin ell)) (z : Complex) : Complex :=
  ((3*canonicalFour z-2-scale z*difference ell index z)*fourth P ell index z-
    3*scale z*qDeriv (fourth P ell index) z)/ell

theorem actual_fourth (P : MvPolynomial (Fin 2) Complex) (ell : Nat) [NeZero ell]
    (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0)
    (dgNZ : weightedX P (complexConjugate ell index) jFunction z≠0) :
    fourth P ell index z=scale z^2*(targetE4 ell index z/(ell : Complex)^4) := by
  unfold fourth
  rw [SEAEtaRegularFourth59.fourth_scale _ _ _ _ _ _ _ _ _
    (scale_nonzero z fourNZ sixNZ) fourNZ
      (by exact_mod_cast Nat.ne_of_gt (SEAEtaParameters.source_s_positive ell)) dgNZ,
    SEAEtaRegularFourthAnalytic59.actual_regular_fourth_target P ell index relationZero z upper fourNZ dgNZ]

theorem locally_actual_fourth (P : MvPolynomial (Fin 2) Complex) (ell : Nat) [NeZero ell]
    (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0)
    (dgNZ : weightedX P (complexConjugate ell index) jFunction z≠0) :
    fourth P ell index =ᶠ[𝓝 z] (fun w => scale w^2*(targetE4 ell index w/(ell : Complex)^4)) := by
  have hg := (conjugate_regular_and_nonzero ell index z upper).1
  have hj := j_regular z upper
  have hdg : DifferentiableAt Complex (weightedX P (complexConjugate ell index) jFunction) z :=
    hg.mul (value_hasDerivAt (pderiv 0 P) hg.hasDerivAt hj.hasDerivAt).differentiableAt
  filter_upwards [isOpen_upperHalfPlaneSet.mem_nhds upper,
    (e4_regular z upper).continuousAt.eventually_ne fourNZ,
    (e6_regular z upper).continuousAt.eventually_ne sixNZ,
    hdg.continuousAt.eventually_ne dgNZ] with w hw h4 h6 hdg
  exact actual_fourth P ell index relationZero w hw h4 h6 hdg

theorem actual_fourth_derivative (P : MvPolynomial (Fin 2) Complex) (ell : Nat) [NeZero ell]
    (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0)
    (dgNZ : weightedX P (complexConjugate ell index) jFunction z≠0) :
    qDeriv (fourth P ell index) z=
      2*scale z*qDeriv scale z*(targetE4 ell index z/(ell : Complex)^4)+
        scale z^2*((e2 z-difference ell index z)*(targetE4 ell index z/(ell : Complex)^4)-
          (ell : Complex)*(targetE6 ell index z/(ell : Complex)^6))/3 := by
  have locallyEqual := locally_actual_fourth P ell index relationZero z upper fourNZ sixNZ dgNZ
  have hs := (scale_regular z upper sixNZ).hasDerivAt.fun_pow 2
  have ht := (target_e4_regular ell index z upper).hasDerivAt.div_const ((ell : Complex)^4)
  unfold qDeriv
  rw [locallyEqual.deriv_eq,(hs.fun_mul ht).deriv]
  have target := normalized_target_e4_q_derivative ell index z upper
  unfold qDeriv at target
  calc
    _ = 2*scale z*((2*(Real.pi : Complex)*Complex.I)⁻¹*deriv scale z)*
          (targetE4 ell index z/(ell : Complex)^4)+
        scale z^2*((2*(Real.pi : Complex)*Complex.I)⁻¹*
          deriv (fun w => targetE4 ell index w/(ell : Complex)^4) z) := by
      rw [ht.deriv]
      norm_num
      ring
    _ = _ := by rw [target]; ring

theorem actual_signed_sixth (P : MvPolynomial (Fin 2) Complex) (ell : Nat) [NeZero ell]
    (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0)
    (dgNZ : weightedX P (complexConjugate ell index) jFunction z≠0) :
    sixth P ell index z=scale z^3*(targetE6 ell index z/(ell : Complex)^6) := by
  have nonzero : (ell : Complex)≠0 := by exact_mod_cast NeZero.ne ell
  unfold sixth
  rw [actual_fourth P ell index relationZero z upper fourNZ sixNZ dgNZ,
    actual_fourth_derivative P ell index relationZero z upper fourNZ sixNZ dgNZ,
    ← canonical_connection z upper sixNZ]
  field_simp [nonzero]
  ring

theorem generated_signed_sixth (zeta : Complexˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0)
    (dgNZ : weightedX (SEAEtaGeneratedRelation59.relation zeta ell terms)
      (complexConjugate ell index) jFunction z≠0) :
    sixth (SEAEtaGeneratedRelation59.relation zeta ell terms) ell index z=
      scale z^3*(targetE6 ell index z/(ell : Complex)^6) :=
  actual_signed_sixth _ ell index
    (SEAEtaGeneratedRelation59.actual_conjugate_is_generated_root zeta ell terms Fact.out primitive index)
    z z.2 fourNZ sixNZ dgNZ

end Cryptopals.SEAEtaCanonicalRegularTarget59
