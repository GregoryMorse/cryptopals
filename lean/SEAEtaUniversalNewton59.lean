import SEAEtaIntegralTrace59
import Mathlib.Data.Nat.Prime.Factorial

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! One integral three-variable Newton construction, with variables
(g,j,t) and the single denominator constraint (ell+1)! * t = 1. The
same polynomial specializes in characteristic zero and every admissible
finite field; no map from Q to a positive-characteristic field is used. -/
namespace Cryptopals.SEAEtaUniversalNewton59

open MvPolynomial Polynomial SEAEtaIntegralTrace59 SEAEtaPolynomialSeries
open SEAEtaFiniteGeneratorBridge

noncomputable def evaluation {F : Type*} [CommRing F] (x y t : F) :
    MvPolynomial (Fin 3) ℤ →+* F :=
  MvPolynomial.eval₂Hom (Int.castRingHom F) (fun i => if i = 0 then x else if i = 1 then y else t)

theorem evaluation_C {F : Type*} [CommRing F] (x y t : F) (a : ℤ) :
    evaluation x y t (MvPolynomial.C a) = (a : F) := by
  change MvPolynomial.eval₂ (Int.castRingHom F) _ (MvPolynomial.C a) = _
  rw [MvPolynomial.eval₂_C]
  rfl

theorem evaluation_X {F : Type*} [CommRing F] (x y t : F) (i : Fin 3) :
    evaluation x y t (MvPolynomial.X i) = (if i = 0 then x else if i = 1 then y else t) := by
  change MvPolynomial.eval₂ (Int.castRingHom F) _ (MvPolynomial.X i) = _
  rw [MvPolynomial.eval₂_X]

noncomputable def inverseCell (bound k : Nat) : MvPolynomial (Fin 3) ℤ :=
  MvPolynomial.C ((bound.factorial / k : Nat) : ℤ) * MvPolynomial.X 2

theorem inverse_cell_value {F : Type*} [Field F]
    (bound k : Nat) (positive : 0 < k) (within : k ≤ bound)
    (x y t : F) (unit : (bound.factorial : F) * t = 1) :
    evaluation x y t (inverseCell bound k) = (k : F)⁻¹ := by
  have divides := Nat.dvd_factorial positive within
  have product : (k : F) * ((bound.factorial / k : Nat) : F) = (bound.factorial : F) := by
    rw [← Nat.cast_mul, Nat.mul_div_cancel' divides]
  have inverseProduct : (k : F) * (((bound.factorial / k : Nat) : F) * t) = 1 := by
    rw [← mul_assoc, product]
    exact unit
  have nonzero : (k : F) ≠ 0 := by
    intro zero
    rw [zero, zero_mul] at inverseProduct
    exact zero_ne_one inverseProduct
  have evaluated : evaluation x y t (inverseCell bound k) =
      ((bound.factorial / k : Nat) : F) * t := by
    simp only [inverseCell, map_mul, evaluation_C, evaluation_X, Int.cast_natCast,
      show (2 : Fin 3) ≠ 0 by decide, show (2 : Fin 3) ≠ 1 by decide, ite_false]
  rw [evaluated]
  have result : ((bound.factorial / k : Nat) : F) * t = 1 / (k : F) := by
    apply (eq_div_iff nonzero).mpr
    simpa only [mul_comm] using inverseProduct
  simpa only [one_div] using result

noncomputable def recover (bound : Nat) (sums : Nat → MvPolynomial (Fin 3) ℤ) :
    Nat → MvPolynomial (Fin 3) ℤ
  | 0 => 1
  | n + 1 => -(∑ j : Fin (n + 1), recover bound sums j * sums (n + 1 - j)) *
      inverseCell bound (n + 1)
termination_by n => n
decreasing_by exact j.isLt

theorem recover_evaluation {F : Type*} [Field F]
    (bound : Nat) (sums : Nat → MvPolynomial (Fin 3) ℤ)
    (x y t : F) (unit : (bound.factorial : F) * t = 1)
    (n : Nat) (within : n ≤ bound) :
    evaluation x y t (recover bound sums n) =
      SEAEtaNewton.recover (fun i => evaluation x y t (sums i)) n := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    cases n with
    | zero => simp [recover, SEAEtaNewton.recover]
    | succ n =>
      simp only [recover, map_mul, map_neg, map_sum, SEAEtaNewton.recover]
      rw [inverse_cell_value bound (n + 1) (by omega) within x y t unit, div_eq_mul_inv]
      congr 2
      apply Finset.sum_congr rfl
      intro j _
      rw [ih j j.isLt (by omega)]

noncomputable def tracePolynomial (ell verificationTerms i : Nat) :
    MvPolynomial (Fin 3) ℤ :=
  ∑ k ∈ Finset.range (sourceWeight ell i + 1),
    MvPolynomial.C (traceCoefficient (R := ℤ) ell verificationTerms i k) *
      MvPolynomial.X 1 ^ (sourceWeight ell i - k)

noncomputable def traceValue {F : Type*} [CommRing F]
    (ell verificationTerms i : Nat) (y : F) : F :=
  ∑ k ∈ Finset.range (sourceWeight ell i + 1),
    (traceCoefficient (R := ℤ) ell verificationTerms i k : F) * y ^ (sourceWeight ell i - k)

theorem trace_polynomial_value {F : Type*} [CommRing F]
    (ell verificationTerms i : Nat) (x y t : F) :
    evaluation x y t (tracePolynomial ell verificationTerms i) =
      traceValue ell verificationTerms i y := by
  simp [tracePolynomial, traceValue, evaluation_X]

noncomputable def relation (ell verificationTerms : Nat) : MvPolynomial (Fin 3) ℤ :=
  ∑ i ∈ Finset.range (ell + 2),
    recover (ell + 1) (tracePolynomial ell verificationTerms) (ell + 1 - i) *
      MvPolynomial.X 0 ^ i

noncomputable def fiber {F : Type*} [Field F] (ell verificationTerms : Nat) (y : F) : F[X] :=
  SEAEtaNewton.assemble (fun i => traceValue ell verificationTerms i y) (ell + 1)

theorem relation_value {F : Type*} [Field F]
    (ell verificationTerms : Nat) (x y t : F)
    (unit : ((ell + 1).factorial : F) * t = 1) :
    evaluation x y t (relation ell verificationTerms) =
      Polynomial.eval x (fiber ell verificationTerms y) := by
  simp only [relation, map_sum, map_mul, map_pow]
  unfold fiber SEAEtaNewton.assemble
  rw [Polynomial.eval_finsetSum]
  apply Finset.sum_congr rfl
  intro i membership
  rw [recover_evaluation (ell + 1) _ x y t unit _ (by omega)]
  simp [trace_polynomial_value, evaluation_X]

theorem complex_trace_value (zeta : ℂˣ) (ell verificationTerms i : Nat) [NeZero ell]
    (primitive : IsPrimitiveRoot zeta ell) (stage : i ≤ ell + 1) (y : ℂ) :
    traceValue ell verificationTerms i y =
      ∑ k ∈ Finset.range (sourceWeight ell i + 1),
        finiteExtractedCoefficient zeta ell i verificationTerms k * y ^ (sourceWeight ell i - k) := by
  unfold traceValue
  rw [complex_extracted_coefficient_eq_integral zeta ell verificationTerms i primitive stage]
  apply Finset.sum_congr rfl
  intro k _
  rw [trace_coefficient_int_cast]

theorem complex_fiber_is_actual_norm (zeta : ℂˣ) (ell verificationTerms : Nat) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell) (z : UpperHalfPlane) :
    fiber ell verificationTerms (SEAEtaJAnalytic.analyticJQuotient z) =
      ∏ index : Option (Fin ell),
        (Polynomial.X - Polynomial.C (SEAEtaAnalyticNorm.conjugate ell z index)) := by
  unfold fiber
  rw [SEAEtaAnalyticNorm.assemble_congr_prefix _
    (fun i => ∑ k ∈ Finset.range (sourceWeight ell i + 1),
      finiteExtractedCoefficient zeta ell i verificationTerms k *
        SEAEtaJAnalytic.analyticJQuotient z ^ (sourceWeight ell i - k))
      (ell + 1) (fun i stage => complex_trace_value zeta ell verificationTerms i primitive stage _)]
  exact SEAEtaAnalyticNorm.assembled_finite_generator_eq_conjugate_norm
    zeta ell verificationTerms prime primitive z

theorem characteristic_zero_denominator (ell : Nat) :
    (((ell + 1).factorial : ℂ) * ((ell + 1).factorial : ℂ)⁻¹) = 1 := by
  exact mul_inv_cancel₀ (by exact_mod_cast Nat.factorial_ne_zero (ell + 1))

theorem prime_field_denominator (p ell : Nat) [Fact (Nat.Prime p)] (large : ell + 1 < p) :
    (((ell + 1).factorial : ZMod p) * ((ell + 1).factorial : ZMod p)⁻¹) = 1 := by
  apply mul_inv_cancel₀
  intro zero
  have divides := (ZMod.natCast_eq_zero_iff _ p).mp zero
  have smaller := (Nat.Prime.dvd_factorial (Fact.out : Nat.Prime p)).mp divides
  omega

theorem prime_field_relation_value (p ell verificationTerms : Nat) [Fact (Nat.Prime p)]
    (large : ell + 1 < p) (x y : ZMod p) :
    evaluation x y (((ell + 1).factorial : ZMod p)⁻¹) (relation ell verificationTerms) =
      Polynomial.eval x (fiber ell verificationTerms y) :=
  relation_value ell verificationTerms x y _ (prime_field_denominator p ell large)

end Cryptopals.SEAEtaUniversalNewton59
