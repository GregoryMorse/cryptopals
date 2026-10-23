import SEAEtaRegularFourth59
import SEAEtaZeroDifference59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The regular fourth-weight formula gives the actual quotient target
at every nonzero dg, including dj=0. The weighted implicit relation is
differentiated without dividing by dj or the E2 difference. -/
namespace Cryptopals.SEAEtaRegularFourthAnalytic59

open Complex ModularForm UpperHalfPlane MvPolynomial
open SEAEtaLogDerivative59 SEAEtaModularDerivatives59 SEAEtaPartialCalculus59
open SEAEtaImplicitSource59 SEAEtaActualFourthTarget59 SEAEtaZeroDifference59
open scoped Topology

theorem implicit_product_derivative (P : MvPolynomial (Fin 2) Complex)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) :
    (SEAEtaParameters.sourceS ell:Complex)*
      ((((e2 z*e4 z-e6 z)/3)*weightedX P (complexConjugate ell index) jFunction z+
        e4 z*qDeriv (weightedX P (complexConjugate ell index) jFunction) z)*difference ell index z+
        e4 z*weightedX P (complexConjugate ell index) jFunction z*qDeriv (difference ell index) z)=
      -12*((e2 z*e6 z-e4 z^2)/2*weightedY P (complexConjugate ell index) jFunction z+
        e6 z*qDeriv (weightedY P (complexConjugate ell index) jFunction) z) := by
  let g := complexConjugate ell index
  let X := weightedX P g jFunction
  let Y := weightedY P g jFunction
  let s : Complex := SEAEtaParameters.sourceS ell
  let A := fun w : Complex => s*e4 w*X w
  let B := fun w : Complex => -12*e6 w
  have hg := (conjugate_regular_and_nonzero ell index z upper).1
  have hj := j_regular z upper
  have hX : DifferentiableAt Complex X z :=
    hg.mul (value_hasDerivAt (pderiv 0 P) hg.hasDerivAt hj.hasDerivAt).differentiableAt
  have hY : DifferentiableAt Complex Y z :=
    hj.mul (value_hasDerivAt (pderiv 1 P) hg.hasDerivAt hj.hasDerivAt).differentiableAt
  have hA : DifferentiableAt Complex A z := ((e4_regular z upper).const_mul s).mul hX
  have hB : DifferentiableAt Complex B z := (e6_regular z upper).const_mul (-12)
  have aDot : qDeriv A z=s*(qDeriv e4 z*X z+e4 z*qDeriv X z) := by
    unfold qDeriv A
    rw [(((e4_regular z upper).hasDerivAt.const_mul s).fun_mul hX.hasDerivAt).deriv]
    ring
  have bDot : qDeriv B z = -12*qDeriv e6 z := by
    unfold qDeriv B
    rw [((e6_regular z upper).hasDerivAt.const_mul (-12)).deriv]
    ring
  have locallyEqual : (fun w => A w*difference ell index w) =ᶠ[𝓝 z] (fun w => B w*Y w) := by
    filter_upwards [isOpen_upperHalfPlaneSet.mem_nhds upper] with w hw
    exact implicit_product_identity P ell index relationZero w hw
  have derivative : qDeriv (fun w => A w*difference ell index w) z=
      qDeriv (fun w => B w*Y w) z := by
    unfold qDeriv
    rw [locallyEqual.deriv_eq]
  rw [product_q_derivative hA (difference_regular ell index z upper),product_q_derivative hB hY,
    aDot,bDot,ramanujan_e4 z upper,ramanujan_e6 z upper] at derivative
  dsimp only [A,B,X,Y,g,s] at derivative
  linear_combination derivative

theorem actual_regular_difference (P : MvPolynomial (Fin 2) Complex)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0)
    (dgNZ : weightedX P (complexConjugate ell index) jFunction z≠0) :
    difference ell index z=SEAEtaRegularFourth59.difference (e4 z) (e6 z)
      (SEAEtaParameters.sourceS ell) (weightedX P (complexConjugate ell index) jFunction z)
      (weightedY P (complexConjugate ell index) jFunction z) :=
  SEAEtaRegularFourth59.difference_of_weighted_identity _ _ _ _ _ _ fourNZ
    (by exact_mod_cast Nat.ne_of_gt (SEAEtaParameters.source_s_positive ell)) dgNZ
    (implicit_product_identity P ell index relationZero z upper)

theorem actual_regular_serre_difference (P : MvPolynomial (Fin 2) Complex)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0)
    (dgNZ : weightedX P (complexConjugate ell index) jFunction z≠0) :
    qDeriv (difference ell index) z-e2 z*difference ell index z/6=
      SEAEtaRegularFourth59.serreDifference (e4 z) (e6 z) (SEAEtaParameters.sourceS ell)
        (weightedX P (complexConjugate ell index) jFunction z)
        (weightedY P (complexConjugate ell index) jFunction z)
        (qDeriv (weightedX P (complexConjugate ell index) jFunction) z)
        (qDeriv (weightedY P (complexConjugate ell index) jFunction) z) :=
  SEAEtaRegularFourth59.serre_difference_of_weighted_derivative _ _ _ _ _ _ _ _ _ _ fourNZ
    (by exact_mod_cast Nat.ne_of_gt (SEAEtaParameters.source_s_positive ell)) dgNZ
    (implicit_product_identity P ell index relationZero z upper)
    (implicit_product_derivative P ell index relationZero z upper)

theorem actual_regular_fourth_target (P : MvPolynomial (Fin 2) Complex)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0)
    (dgNZ : weightedX P (complexConjugate ell index) jFunction z≠0) :
    SEAEtaRegularFourth59.fourth (e4 z) (e6 z) (SEAEtaParameters.sourceS ell)
      (weightedX P (complexConjugate ell index) jFunction z)
      (weightedY P (complexConjugate ell index) jFunction z)
      (qDeriv (weightedX P (complexConjugate ell index) jFunction) z)
      (qDeriv (weightedY P (complexConjugate ell index) jFunction) z) ell=
        targetE4 ell index z/(ell:Complex)^4 := by
  rw [SEAEtaRegularFourth59.fourth,
    ← actual_regular_difference P ell index relationZero z upper fourNZ dgNZ,
    ← actual_regular_serre_difference P ell index relationZero z upper fourNZ dgNZ]
  exact SEAEtaRegularFourth59.fourth_from_ramanujan _ _ _ _ _ _
    (by exact_mod_cast NeZero.ne ell) (difference_q_derivative ell index z upper)

theorem generated_regular_fourth_target (zeta : Complexˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane) (fourNZ : e4 z≠0)
    (dgNZ : weightedX (SEAEtaGeneratedRelation59.relation zeta ell terms)
      (complexConjugate ell index) jFunction z≠0) :
    let P := SEAEtaGeneratedRelation59.relation zeta ell terms
    SEAEtaRegularFourth59.fourth (e4 z) (e6 z) (SEAEtaParameters.sourceS ell)
      (weightedX P (complexConjugate ell index) jFunction z)
      (weightedY P (complexConjugate ell index) jFunction z)
      (qDeriv (weightedX P (complexConjugate ell index) jFunction) z)
      (qDeriv (weightedY P (complexConjugate ell index) jFunction) z) ell=
        targetE4 ell index z/(ell:Complex)^4 :=
  actual_regular_fourth_target _ ell index
    (SEAEtaGeneratedRelation59.actual_conjugate_is_generated_root zeta ell terms Fact.out primitive index)
    z z.2 fourNZ dgNZ

end Cryptopals.SEAEtaRegularFourthAnalytic59
