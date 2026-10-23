import SEAEtaImplicitSource59
import SEAEtaCurveTarget59

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! The eta proposal's zero-j-partial branch needs the second j-partial.
The correction follows by differentiating the polynomial implicit identity
and the Ramanujan difference, without dividing by a zero first derivative. -/
namespace Cryptopals.SEAEtaZeroDifference59

open Complex ModularForm UpperHalfPlane MvPolynomial
open SEAEtaLogDerivative59 SEAEtaModularDerivatives59 SEAEtaPartialCalculus59
open SEAEtaImplicitSource59 SEAEtaActualFourthTarget59
open SEAEtaCurveTarget59 SEAComplexWeierstrassCurve
open scoped Topology

section Field

variable {F : Type*} [Field F]

def zeroDifferenceDot (s dg yy jDot : F) : F := 12 * yy * jDot ^ 2 / (s * dg)

def zeroFourth (source4 s dg yy jDot level : F) : F :=
  (source4 + 12 * zeroDifferenceDot s dg yy jDot) / level ^ 2

theorem zero_difference_dot_of_weighted_chain
    (source4 source6 j jDot yy dg djDot differenceDot s : F)
    (fourNonzero : source4 ≠ 0) (sNonzero : s ≠ 0) (dgNonzero : dg ≠ 0)
    (jDerivative : jDot = -j * source6 / source4)
    (djDerivative : djDot = j * (jDot * yy))
    (productDerivative : s * source4 * dg * differenceDot = -12 * source6 * djDot) :
    differenceDot = zeroDifferenceDot s dg yy jDot := by
  unfold zeroDifferenceDot
  rw [djDerivative] at productDerivative
  rw [jDerivative] at productDerivative ⊢
  field_simp [fourNonzero, sNonzero, dgNonzero] at productDerivative ⊢
  linear_combination productDerivative

theorem zero_fourth_from_ramanujan [NeZero (12 : F)]
    (source2 source4 target2 target4 differenceDot level : F)
    (levelNonzero : level ≠ 0) (zero : source2 - target2 / level = 0)
    (ramanujan : differenceDot = (source2 ^ 2 - source4) / 12 -
      (target2 ^ 2 - target4) / (12 * level ^ 2)) :
    (source4 + 12 * differenceDot) / level ^ 2 = target4 / level ^ 4 := by
  have target : target2 = level * source2 := by
    have same := (eq_div_iff levelNonzero).mp (sub_eq_zero.mp zero)
    linear_combination -same
  rw [target] at ramanujan
  field_simp [levelNonzero, NeZero.ne (12 : F)] at ramanujan ⊢
  linear_combination (norm := ring_nf) ramanujan

theorem zero_difference_dot_scale (q s dg yy jDot : F) :
    zeroDifferenceDot s dg yy (q * jDot) = q ^ 2 * zeroDifferenceDot s dg yy jDot := by
  unfold zeroDifferenceDot
  ring

theorem zero_fourth_scale (q source4 s dg yy jDot level : F) :
    zeroFourth (q ^ 2 * source4) s dg yy (q * jDot) level =
      q ^ 2 * zeroFourth source4 s dg yy jDot level := by
  unfold zeroFourth
  rw [zero_difference_dot_scale]
  ring

end Field

theorem implicit_product_identity (P : MvPolynomial (Fin 2) ℂ)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w) = 0)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    (SEAEtaParameters.sourceS ell : ℂ) * e4 z *
        weightedX P (complexConjugate ell index) jFunction z * difference ell index z =
      -12 * e6 z * weightedY P (complexConjugate ell index) jFunction z := by
  have original := implicit_derivative_zero P ell index relationZero z upper
  have scaled := congrArg (fun x : ℂ => (-12 * e4 z) * x) original
  rw [mul_zero] at scaled
  have algebra :
      (-12 * e4 z) *
        (value (pderiv 0 P) (complexConjugate ell index z) (jFunction z) *
          (-(SEAEtaParameters.sourceS ell : ℂ) / 12 * difference ell index z *
            complexConjugate ell index z) +
          value (pderiv 1 P) (complexConjugate ell index z) (jFunction z) *
            (-e4 z ^ 2 * e6 z / delta z)) =
      (SEAEtaParameters.sourceS ell : ℂ) * e4 z *
          weightedX P (complexConjugate ell index) jFunction z * difference ell index z +
        12 * e6 z * weightedY P (complexConjugate ell index) jFunction z := by
    unfold weightedX weightedY jFunction
    ring
  rw [algebra] at scaled
  linear_combination scaled

theorem difference_zero_of_dj_zero (P : MvPolynomial (Fin 2) ℂ)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w) = 0)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet) (four : e4 z ≠ 0)
    (dg : weightedX P (complexConjugate ell index) jFunction z ≠ 0)
    (dj : weightedY P (complexConjugate ell index) jFunction z = 0) :
    difference ell index z = 0 := by
  have product := implicit_product_identity P ell index relationZero z upper
  rw [dj, mul_zero] at product
  have sNonzero : (SEAEtaParameters.sourceS ell : ℂ) ≠ 0 := by
    exact_mod_cast Nat.ne_of_gt (SEAEtaParameters.source_s_positive ell)
  exact (mul_eq_zero.mp product).resolve_left (mul_ne_zero (mul_ne_zero sNonzero four) dg)

theorem zero_product_derivative (P : MvPolynomial (Fin 2) ℂ)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w) = 0)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet)
    (zero : difference ell index z = 0)
    (dj : weightedY P (complexConjugate ell index) jFunction z = 0) :
    (SEAEtaParameters.sourceS ell : ℂ) * e4 z *
        weightedX P (complexConjugate ell index) jFunction z * qDeriv (difference ell index) z =
      -12 * e6 z * qDeriv (weightedY P (complexConjugate ell index) jFunction) z := by
  let g := complexConjugate ell index
  let X := weightedX P g jFunction
  let Y := weightedY P g jFunction
  let A := fun w : ℂ => (SEAEtaParameters.sourceS ell : ℂ) * e4 w * X w
  let B := fun w : ℂ => -12 * e6 w
  have hg := (conjugate_regular_and_nonzero ell index z upper).1
  have hj := j_regular z upper
  have hX : DifferentiableAt ℂ X z :=
    hg.mul (value_hasDerivAt (pderiv 0 P) hg.hasDerivAt hj.hasDerivAt).differentiableAt
  have hY : DifferentiableAt ℂ Y z :=
    hj.mul (value_hasDerivAt (pderiv 1 P) hg.hasDerivAt hj.hasDerivAt).differentiableAt
  have hA : DifferentiableAt ℂ A z :=
    ((e4_regular z upper).const_mul _).mul hX
  have hB : DifferentiableAt ℂ B z := (e6_regular z upper).const_mul _
  have locallyEqual : (fun w => A w * difference ell index w) =ᶠ[𝓝 z]
      (fun w => B w * Y w) := by
    filter_upwards [isOpen_upperHalfPlaneSet.mem_nhds upper] with w hw
    exact implicit_product_identity P ell index relationZero w hw
  have derivative : qDeriv (fun w => A w * difference ell index w) z =
      qDeriv (fun w => B w * Y w) z := by
    unfold qDeriv
    rw [locallyEqual.deriv_eq]
  rw [product_q_derivative hA (difference_regular ell index z upper),
    product_q_derivative hB hY] at derivative
  simpa only [A, B, X, Y, g, zero, dj, mul_zero, zero_add] using derivative

theorem zero_difference_derivative (P : MvPolynomial (Fin 2) ℂ)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w) = 0)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet) (four : e4 z ≠ 0)
    (dg : weightedX P (complexConjugate ell index) jFunction z ≠ 0)
    (dj : weightedY P (complexConjugate ell index) jFunction z = 0) :
    qDeriv (difference ell index) z = zeroDifferenceDot (SEAEtaParameters.sourceS ell : ℂ)
      (weightedX P (complexConjugate ell index) jFunction z)
      (value (pderiv 1 (pderiv 1 P)) (complexConjugate ell index z) (jFunction z))
      (qDeriv jFunction z) := by
  have zero := difference_zero_of_dj_zero P ell index relationZero z upper four dg dj
  have gDot : qDeriv (complexConjugate ell index) z = 0 := by
    rw [conjugate_q_derivative ell index z upper, zero, mul_zero, zero_mul]
  have jNonzero : jFunction z ≠ 0 := div_ne_zero (pow_ne_zero _ four) (delta_nonzero z upper)
  have partialZero : value (pderiv 1 P) (complexConjugate ell index z) (jFunction z) = 0 :=
    (mul_eq_zero.mp dj).resolve_left jNonzero
  have dy := weighted_y_q_derivative P
    (conjugate_regular_and_nonzero ell index z upper).1 (j_regular z upper)
  rw [partialZero, gDot, mul_zero, zero_add, zero_mul, add_zero] at dy
  have jDerivative : qDeriv jFunction z = -jFunction z * e6 z / e4 z := by
    rw [j_q_derivative z upper]
    unfold jFunction
    field_simp [four, delta_nonzero z upper]
  have sNonzero : (SEAEtaParameters.sourceS ell : ℂ) ≠ 0 := by
    exact_mod_cast Nat.ne_of_gt (SEAEtaParameters.source_s_positive ell)
  exact zero_difference_dot_of_weighted_chain _ _ _ _ _ _ _ _ _ four sNonzero dg
    jDerivative dy (zero_product_derivative P ell index relationZero z upper zero dj)

theorem zero_fourth_actual_target (P : MvPolynomial (Fin 2) ℂ)
    (ell : Nat) [NeZero ell] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w) = 0)
    (z : ℂ) (upper : z ∈ upperHalfPlaneSet) (four : e4 z ≠ 0)
    (dg : weightedX P (complexConjugate ell index) jFunction z ≠ 0)
    (dj : weightedY P (complexConjugate ell index) jFunction z = 0) :
    zeroFourth (e4 z) (SEAEtaParameters.sourceS ell)
      (weightedX P (complexConjugate ell index) jFunction z)
      (value (pderiv 1 (pderiv 1 P)) (complexConjugate ell index z) (jFunction z))
      (qDeriv jFunction z) ell = targetE4 ell index z / (ell : ℂ) ^ 4 := by
  have : NeZero (12 : ℂ) := ⟨by norm_num⟩
  have zero := difference_zero_of_dj_zero P ell index relationZero z upper four dg dj
  have derivative := zero_difference_derivative P ell index relationZero z upper four dg dj
  unfold zeroFourth
  rw [← derivative]
  exact zero_fourth_from_ramanujan (F := ℂ) _ _ _ _ _ _
    (by exact_mod_cast NeZero.ne ell) zero (difference_q_derivative ell index z upper)

theorem zero_branch_actual_a4 (P : MvPolynomial (Fin 2) ℂ)
    (ell : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell))
    (relationZero : ∀ w : UpperHalfPlane,
      value P (complexConjugate ell index w) (jFunction w) = 0)
    (z : UpperHalfPlane) (four : e4 z ≠ 0)
    (dg : weightedX P (complexConjugate ell index) jFunction z ≠ 0)
    (dj : weightedY P (complexConjugate ell index) jFunction z = 0) :
    -3 * (ell : ℂ) ^ 4 *
      zeroFourth (periodScale ^ 2 * e4 z) (SEAEtaParameters.sourceS ell)
        (weightedX P (complexConjugate ell index) jFunction z)
        (value (pderiv 1 (pderiv 1 P)) (complexConjugate ell index z) (jFunction z))
        (-(periodScale ^ 2 * e4 z) * (periodScale ^ 2 * e4 z) *
          (periodScale ^ 3 * e6 z) / (periodScale ^ 6 * delta z)) ell =
      (quotientCurve z ell index).a₄ := by
  have physical :
      -(periodScale ^ 2 * e4 z) * (periodScale ^ 2 * e4 z) *
          (periodScale ^ 3 * e6 z) / (periodScale ^ 6 * delta z) =
        periodScale * qDeriv jFunction z := by
    rw [j_q_derivative z z.2]
    field_simp [period_scale_nonzero, delta_nonzero z z.2]
  rw [physical, zero_fourth_scale,
    zero_fourth_actual_target P ell index relationZero z z.2 four dg dj, quotient_a4]
  have levelNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  field_simp [levelNonzero]

theorem generated_zero_branch_actual_a4 (zeta : ℂˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane) (four : e4 z ≠ 0)
    (dg : weightedX (SEAEtaGeneratedRelation59.relation zeta ell terms)
      (complexConjugate ell index) jFunction z ≠ 0)
    (dj : weightedY (SEAEtaGeneratedRelation59.relation zeta ell terms)
      (complexConjugate ell index) jFunction z = 0) :
    let P := SEAEtaGeneratedRelation59.relation zeta ell terms;
    -3 * (ell : ℂ) ^ 4 *
      zeroFourth (periodScale ^ 2 * e4 z) (SEAEtaParameters.sourceS ell)
        (weightedX P (complexConjugate ell index) jFunction z)
        (value (pderiv 1 (pderiv 1 P)) (complexConjugate ell index z) (jFunction z))
        (-(periodScale ^ 2 * e4 z) * (periodScale ^ 2 * e4 z) *
          (periodScale ^ 3 * e6 z) / (periodScale ^ 6 * delta z)) ell =
      (quotientCurve z ell index).a₄ :=
  zero_branch_actual_a4 _ ell index
    (SEAEtaGeneratedRelation59.actual_conjugate_is_generated_root
      zeta ell terms Fact.out primitive index) z four dg dj

end Cryptopals.SEAEtaZeroDifference59
