import SEAEtaRegularProgram59
import SEAEtaCanonicalRegularTarget59
import SEAElkiesCoefficientMap59

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! Identify the compiled regular program with the actual signed quotient
forms. The only input relation is the same generated eta polynomial. -/
namespace Cryptopals.SEAEtaRegularProgramAnalytic59

open Complex UpperHalfPlane MvPolynomial Filter
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAEtaRationalPolynomial59
open SEAEtaRationalDirection59 SEAEtaRegularProgram59
open SEAEtaLogDerivative59 SEAEtaModularDerivatives59 SEAEtaPartialCalculus59
open SEAEtaImplicitSource59 SEAEtaActualFourthTarget59 SEAEtaCanonicalConnection59
open scoped Topology

variable {A : Type*} [CommRing A]

noncomputable def actualEvaluation (c : A →+* Complex) (ell : Nat)
    (index : Option (Fin ell)) (z : Complex) : Ring (A := A) →+* Complex :=
  evaluation c (complexConjugate ell index z) (jFunction z)

theorem partial_value (c : A →+* Complex) (P : MvPolynomial (Fin 2) A)
    (x y : Complex) (dx dy : Nat) :
    SEAEtaRationalExpression59.value (evaluation c x y) (partialAt lift P eta j dx dy)=
      SEAEtaPartialCalculus59.value
        ((pderiv 0)^[dx] ((pderiv 1)^[dy] (MvPolynomial.map c P))) x y := by
  obtain ⟨hx,hy⟩ := argument_values c x y
  rw [value_partial_at,coefficient_evaluation,hx,hy,
    SEAElkiesCoefficientMap59.iterated_partial_map,SEAElkiesCoefficientMap59.iterated_partial_map]
  rw [MvPolynomial.eval₂_eq_eval_map]
  rfl

theorem weighted_values (c : A →+* Complex) (P : MvPolynomial (Fin 2) A)
    (ell : Nat) (index : Option (Fin ell)) (z : Complex) :
    SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (dg P)=
      weightedX (MvPolynomial.map c P) (complexConjugate ell index) jFunction z ∧
    SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (dj P)=
      weightedY (MvPolynomial.map c P) (complexConjugate ell index) jFunction z := by
  obtain ⟨hx,hy⟩ := argument_values c (complexConjugate ell index z) (jFunction z)
  simp only [dg,dj,actualEvaluation,value_mul,partial_value,hx,hy,Function.iterate_one,
    Function.iterate_zero,Function.id_def,weightedX,weightedY,and_self]

theorem four_value (c : A →+* Complex) (ell : Nat) (index : Option (Fin ell))
    (z : Complex) (upper : z∈upperHalfPlaneSet) (sixNZ : e6 z≠0) :
    SEAEtaRationalExpression59.value (actualEvaluation c ell index z) four=canonicalFour z := by
  rw [actualEvaluation,value_four,canonical_four_j z upper sixNZ]

theorem h_value (c : A →+* Complex) (P : MvPolynomial (Fin 2) A)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      SEAEtaPartialCalculus59.value (MvPolynomial.map c P) (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0)
    (dgNZ : weightedX (MvPolynomial.map c P) (complexConjugate ell index) jFunction z≠0) :
    SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (h P (SEAEtaParameters.sourceS ell))=
      scale z*difference ell index z := by
  have scaled := SEAEtaRegularFourth59.difference_scale (scale z) (e4 z) (e6 z)
    (SEAEtaParameters.sourceS ell)
    (weightedX (MvPolynomial.map c P) (complexConjugate ell index) jFunction z)
    (weightedY (MvPolynomial.map c P) (complexConjugate ell index) jFunction z)
    (scale_nonzero z fourNZ sixNZ) fourNZ
      (by exact_mod_cast Nat.ne_of_gt (SEAEtaParameters.source_s_positive ell)) dgNZ
  rw [canonical_four_scaled z sixNZ,canonical_six_scaled z sixNZ,
    ← SEAEtaRegularFourthAnalytic59.actual_regular_difference _ ell index relationZero z upper fourNZ dgNZ] at scaled
  rw [actualEvaluation,value_h]
  change SEAEtaRegularFourth59.difference
    (SEAEtaRationalExpression59.value (actualEvaluation c ell index z) four)
    (SEAEtaRationalExpression59.value (actualEvaluation c ell index z) four) _
    (SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (dg P))
    (SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (dj P))=_
  rw [four_value c ell index z upper sixNZ,(weighted_values c P ell index z).1,
    (weighted_values c P ell index z).2]
  exact scaled

theorem eta_dot_value (c : A →+* Complex) (P : MvPolynomial (Fin 2) A)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      SEAEtaPartialCalculus59.value (MvPolynomial.map c P) (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0)
    (dgNZ : weightedX (MvPolynomial.map c P) (complexConjugate ell index) jFunction z≠0) :
    SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (etaDot P (SEAEtaParameters.sourceS ell))=
      scale z*qDeriv (complexConjugate ell index) z := by
  have hx := (argument_values c (complexConjugate ell index z) (jFunction z)).1
  simp only [etaDot,value_mul,value_div,value_neg,value_natural]
  rw [h_value c P ell index relationZero z upper fourNZ sixNZ dgNZ]
  change _ * SEAEtaRationalExpression59.value (evaluation c (complexConjugate ell index z) (jFunction z)) eta=_
  rw [hx,conjugate_q_derivative ell index z upper]
  ring

theorem derivative_chain_values (c : A →+* Complex) (P : MvPolynomial (Fin 2) A)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      SEAEtaPartialCalculus59.value (MvPolynomial.map c P) (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0)
    (dgNZ : weightedX (MvPolynomial.map c P) (complexConjugate ell index) jFunction z≠0) :
    SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (dgDot P (SEAEtaParameters.sourceS ell))=
      scale z*qDeriv (weightedX (MvPolynomial.map c P) (complexConjugate ell index) jFunction) z ∧
    SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (djDot P (SEAEtaParameters.sourceS ell))=
      scale z*qDeriv (weightedY (MvPolynomial.map c P) (complexConjugate ell index) jFunction) z := by
  have hg := (conjugate_regular_and_nonzero ell index z upper).1
  have hj := j_regular z upper
  have eDot := eta_dot_value c P ell index relationZero z upper fourNZ sixNZ dgNZ
  dsimp only [actualEvaluation] at eDot
  have jDot := canonical_j_derivative z upper sixNZ
  obtain ⟨hx,hy⟩ := argument_values c (complexConjugate ell index z) (jFunction z)
  simp only [dgDot,djDot,value_add,value_mul,value_neg,eDot,actualEvaluation,partial_value,hx,hy,
    Function.iterate_succ_apply',Function.iterate_zero_apply]
  rw [← jDot,weighted_x_q_derivative _ hg hj,weighted_y_q_derivative _ hg hj]
  constructor <;> ring

theorem fourth_value (c : A →+* Complex) (P : MvPolynomial (Fin 2) A)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      SEAEtaPartialCalculus59.value (MvPolynomial.map c P) (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0)
    (dgNZ : weightedX (MvPolynomial.map c P) (complexConjugate ell index) jFunction z≠0) :
    SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (fourth P ell (SEAEtaParameters.sourceS ell))=
      SEAEtaCanonicalRegularTarget59.fourth (MvPolynomial.map c P) ell index z := by
  rw [actualEvaluation,value_fourth]
  change SEAEtaRegularFourth59.fourth
    (SEAEtaRationalExpression59.value (actualEvaluation c ell index z) four)
    (SEAEtaRationalExpression59.value (actualEvaluation c ell index z) four) _
    (SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (dg P))
    (SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (dj P))
    (SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (dgDot P (SEAEtaParameters.sourceS ell)))
    (SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (djDot P (SEAEtaParameters.sourceS ell))) _=_
  rw [four_value c ell index z upper sixNZ,(weighted_values c P ell index z).1,
    (weighted_values c P ell index z).2,
    (derivative_chain_values c P ell index relationZero z upper fourNZ sixNZ dgNZ).1,
    (derivative_chain_values c P ell index relationZero z upper fourNZ sixNZ dgNZ).2]
  rw [SEAEtaCanonicalRegularTarget59.fourth,canonical_four_scaled z sixNZ,canonical_six_scaled z sixNZ]

theorem locally_fourth_value (c : A →+* Complex) (P : MvPolynomial (Fin 2) A)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      SEAEtaPartialCalculus59.value (MvPolynomial.map c P) (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0)
    (dgNZ : weightedX (MvPolynomial.map c P) (complexConjugate ell index) jFunction z≠0) :
    (fun w => SEAEtaRationalExpression59.value (actualEvaluation c ell index w)
      (fourth P ell (SEAEtaParameters.sourceS ell))) =ᶠ[𝓝 z]
        SEAEtaCanonicalRegularTarget59.fourth (MvPolynomial.map c P) ell index := by
  have hg := (conjugate_regular_and_nonzero ell index z upper).1
  have hj := j_regular z upper
  have hdg : DifferentiableAt Complex (weightedX (MvPolynomial.map c P) (complexConjugate ell index) jFunction) z :=
    hg.mul (value_hasDerivAt (pderiv 0 (MvPolynomial.map c P)) hg.hasDerivAt hj.hasDerivAt).differentiableAt
  filter_upwards [isOpen_upperHalfPlaneSet.mem_nhds upper,
    (e4_regular z upper).continuousAt.eventually_ne fourNZ,
    (e6_regular z upper).continuousAt.eventually_ne sixNZ,
    hdg.continuousAt.eventually_ne dgNZ] with w hw h4 h6 hdg
  exact fourth_value c P ell index relationZero w hw h4 h6 hdg

theorem fourth_dot_value (c : A →+* Complex) (P : MvPolynomial (Fin 2) A)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      SEAEtaPartialCalculus59.value (MvPolynomial.map c P) (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0)
    (dgNZ : weightedX (MvPolynomial.map c P) (complexConjugate ell index) jFunction z≠0)
    (etaGood : Good (actualEvaluation c ell index z) (etaDot P (SEAEtaParameters.sourceS ell)))
    (fourthGood : Good (actualEvaluation c ell index z) (fourth P ell (SEAEtaParameters.sourceS ell))) :
    SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (fourthDot P ell (SEAEtaParameters.sourceS ell))=
      scale z*qDeriv (SEAEtaCanonicalRegularTarget59.fourth (MvPolynomial.map c P) ell index) z := by
  have xDot : (scale z*(2*(Real.pi : Complex)*Complex.I)⁻¹)*deriv (complexConjugate ell index) z=
      SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (etaDot P (SEAEtaParameters.sourceS ell)) := by
    rw [eta_dot_value c P ell index relationZero z upper fourNZ sixNZ dgNZ]
    unfold qDeriv
    ring
  have yDot : (scale z*(2*(Real.pi : Complex)*Complex.I)⁻¹)*deriv jFunction z=
      SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (-j) := by
    change _ = -SEAEtaRationalExpression59.value (evaluation c (complexConjugate ell index z) (jFunction z)) j
    rw [(argument_values c (complexConjugate ell index z) (jFunction z)).2]
    calc
      _ = scale z*qDeriv jFunction z := by unfold qDeriv; ring
      _ = _ := canonical_j_derivative z upper sixNZ
  have derivative := (fourth_derivative c (complexConjugate ell index) jFunction z
    (scale z*(2*(Real.pi : Complex)*Complex.I)⁻¹) P ell (SEAEtaParameters.sourceS ell)
    (conjugate_regular_and_nonzero ell index z upper).1 (j_regular z upper)
    xDot yDot etaGood fourthGood).2
  have locallyEqual := locally_fourth_value c P ell index relationZero z upper fourNZ sixNZ dgNZ
  change (scale z*(2*(Real.pi : Complex)*Complex.I)⁻¹)*
    deriv (fun w => SEAEtaRationalExpression59.value (actualEvaluation c ell index w)
      (fourth P ell (SEAEtaParameters.sourceS ell))) z=
        SEAEtaRationalExpression59.value (actualEvaluation c ell index z)
          (fourthDot P ell (SEAEtaParameters.sourceS ell)) at derivative
  change _ = scale z*((2*(Real.pi : Complex)*Complex.I)⁻¹*
    deriv (SEAEtaCanonicalRegularTarget59.fourth (MvPolynomial.map c P) ell index) z)
  rw [← derivative]
  rw [locallyEqual.deriv_eq]
  ring

theorem signed_sixth_value (c : A →+* Complex) (P : MvPolynomial (Fin 2) A)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      SEAEtaPartialCalculus59.value (MvPolynomial.map c P) (complexConjugate ell index w) (jFunction w)=0)
    (z : Complex) (upper : z∈upperHalfPlaneSet) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0)
    (dgNZ : weightedX (MvPolynomial.map c P) (complexConjugate ell index) jFunction z≠0)
    (etaGood : Good (actualEvaluation c ell index z) (etaDot P (SEAEtaParameters.sourceS ell)))
    (fourthGood : Good (actualEvaluation c ell index z) (fourth P ell (SEAEtaParameters.sourceS ell))) :
    SEAEtaRationalExpression59.value (actualEvaluation c ell index z) (sixth P ell (SEAEtaParameters.sourceS ell))=
      scale z^3*(SEAEtaActualSixthTarget59.targetE6 ell index z/(ell : Complex)^6) := by
  simp only [sixth,value_div,value_sub,value_mul,value_natural]
  rw [four_value c ell index z upper sixNZ,h_value c P ell index relationZero z upper fourNZ sixNZ dgNZ,
    fourth_value c P ell index relationZero z upper fourNZ sixNZ dgNZ,
    fourth_dot_value c P ell index relationZero z upper fourNZ sixNZ dgNZ etaGood fourthGood]
  simpa only [SEAEtaCanonicalRegularTarget59.sixth,Nat.cast_ofNat,mul_assoc] using
    SEAEtaCanonicalRegularTarget59.actual_signed_sixth _ ell index relationZero z upper fourNZ sixNZ dgNZ

end Cryptopals.SEAEtaRegularProgramAnalytic59
