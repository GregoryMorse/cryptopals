import SEAEtaUniversalNewton59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The finite polynomial-Newton arrays in Python/C# compute the actual
scalar Newton norm after specialization. Degree bounds prove that the
allocated prefixes lose no coefficient. This is a source-loop refinement,
not a claim that the positive-characteristic roots are isogeny kernels. -/
namespace Cryptopals.SEAEtaPolynomialNewtonLoop59

open Polynomial SEAEtaPhase SEAEtaIntegralTrace59 SEAEtaPolynomialSeries

variable {F : Type*} [Field F]

theorem source_newton_total (sums previous : Nat → Nat → F) (i n : Nat) :
    (∑ j : Fin i, convolutionCoefficient (previous j) (sums (i - j)) n) =
      ∑ j ∈ Finset.range i,
        convolutionCoefficient (sums (j + 1)) (previous (i - (j + 1))) n := by
  rw [Fin.sum_univ_eq_sum_range
    (fun j : Nat => convolutionCoefficient (previous j) (sums (i - j)) n) i]
  rw [← Finset.sum_range_reflect
    (fun j => convolutionCoefficient (previous j) (sums (i - j)) n) i]
  apply Finset.sum_congr rfl
  intro j member
  have within : j < i := Finset.mem_range.mp member
  have first : i - 1 - j = i - (j + 1) := by omega
  rw [first, show i - (i - (j + 1)) = j + 1 by omega]
  exact convolution_coefficient_comm _ _ _

noncomputable def polynomialRecover (sums : Nat → F[X]) : Nat → F[X]
  | 0 => 1
  | n + 1 => -(∑ j : Fin (n + 1), polynomialRecover sums j * sums (n + 1 - j)) *
      Polynomial.C ((n + 1 : Nat) : F)⁻¹
termination_by n => n
decreasing_by exact j.isLt

theorem polynomial_recover_coefficient (sums : Nat → F[X]) (i n : Nat) :
    (polynomialRecover sums (i + 1)).coeff n =
      -(∑ j : Fin (i + 1), convolutionCoefficient
        (fun k => (polynomialRecover sums j).coeff k)
        (fun k => (sums (i + 1 - j)).coeff k) n) / ((i + 1 : Nat) : F) := by
  simp only [polynomialRecover, coeff_mul_C, coeff_neg, finsetSum_coeff, div_eq_mul_inv]
  congr 2
  apply Finset.sum_congr rfl
  intro j _
  rw [coeff_mul, Finset.Nat.sum_antidiagonal_eq_sum_range_succ_mk]
  rfl

theorem polynomial_recover_degree (weights : Nat → Nat) (sums : Nat → F[X])
    (sourceDegree : ∀ i, (sums i).natDegree ≤ weights i)
    (weightAdd : ∀ i j, j ≤ i → weights j + weights (i - j) ≤ weights i)
    (i : Nat) : (polynomialRecover sums i).natDegree ≤ weights i := by
  induction i using Nat.strong_induction_on with
  | h i ih =>
    cases i with
    | zero => simp [polynomialRecover]
    | succ i =>
      rw [polynomialRecover]
      apply natDegree_mul_le.trans
      simp only [natDegree_C, add_zero, natDegree_neg]
      apply natDegree_sum_le_of_forall_le
      intro j _
      exact natDegree_mul_le.trans
        ((Nat.add_le_add (ih j j.isLt) (sourceDegree _)).trans
          (weightAdd (i + 1) j j.isLt.le))

noncomputable def hostCoefficient (weights : Nat → Nat) (sums : Nat → Nat → F) : Nat → Nat → F
  | 0, n => if n = 0 then 1 else 0
  | i + 1, n =>
      if n ≤ weights (i + 1) then
        -(∑ j : Fin (i + 1), convolutionCoefficient
          (hostCoefficient weights sums j) (sums (i + 1 - j)) n) / ((i + 1 : Nat) : F)
      else 0
termination_by i => i
decreasing_by exact j.isLt

theorem host_coefficient_eq_polynomial (weights : Nat → Nat) (sums : Nat → F[X])
    (sourceDegree : ∀ i, (sums i).natDegree ≤ weights i)
    (weightAdd : ∀ i j, j ≤ i → weights j + weights (i - j) ≤ weights i)
    (i n : Nat) :
    hostCoefficient weights (fun i n => (sums i).coeff n) i n =
      (polynomialRecover sums i).coeff n := by
  induction i using Nat.strong_induction_on generalizing n with
  | h i ih =>
    cases i with
    | zero =>
      by_cases zero : n = 0 <;> simp [hostCoefficient, polynomialRecover, coeff_one, zero]
    | succ i =>
      by_cases inside : n ≤ weights (i + 1)
      · rw [hostCoefficient, ite_eq_left inside, polynomial_recover_coefficient]
        congr 2
        apply Finset.sum_congr rfl
        intro j _
        unfold convolutionCoefficient
        apply Finset.sum_congr rfl
        intro k _
        rw [ih j j.isLt k]
      · rw [hostCoefficient, ite_eq_right inside]
        symm
        exact coeff_eq_zero_of_natDegree_lt
          (lt_of_le_of_lt (polynomial_recover_degree weights sums sourceDegree weightAdd _)
            (by omega))

theorem polynomial_recover_evaluation (sums : Nat → F[X]) (y : F) (i : Nat) :
    (polynomialRecover sums i).eval y = SEAEtaNewton.recover (fun j => (sums j).eval y) i := by
  induction i using Nat.strong_induction_on with
  | h i ih =>
    cases i with
    | zero => simp [polynomialRecover, SEAEtaNewton.recover]
    | succ i =>
      simp only [polynomialRecover, Polynomial.eval_mul, Polynomial.eval_neg,
        Polynomial.eval_finsetSum, Polynomial.eval_C, SEAEtaNewton.recover, div_eq_mul_inv]
      congr 2
      apply Finset.sum_congr rfl
      intro j _
      rw [ih j j.isLt]

theorem source_weight_add (ell : Nat) [NeZero ell] (i j : Nat) (within : j ≤ i) :
    sourceWeight ell j + sourceWeight ell (i - j) ≤ sourceWeight ell i :=
  (newton_weight_carry ell (SEAEtaParameters.sourceV ell) i j (NeZero.pos ell) within).2

noncomputable def sourceTracePolynomial (ell verificationTerms i : Nat) : F[X] :=
  ∑ k ∈ Finset.range (sourceWeight ell i + 1),
    Polynomial.monomial (sourceWeight ell i - k)
      (traceCoefficient (R := ℤ) ell verificationTerms i k : F)

theorem source_trace_degree (ell verificationTerms i : Nat) :
    (sourceTracePolynomial (F := F) ell verificationTerms i).natDegree ≤ sourceWeight ell i := by
  apply natDegree_sum_le_of_forall_le
  intro k _
  exact (natDegree_monomial_le _).trans (Nat.sub_le _ _)

theorem source_trace_evaluation (ell verificationTerms i : Nat) (y : F) :
    (sourceTracePolynomial ell verificationTerms i).eval y =
      SEAEtaUniversalNewton59.traceValue ell verificationTerms i y := by
  simp only [sourceTracePolynomial, SEAEtaUniversalNewton59.traceValue,
    Polynomial.eval_finsetSum, Polynomial.eval_monomial]

noncomputable def sourceTraceCell (ell verificationTerms i n : Nat) : F :=
  if n ≤ sourceWeight ell i then
    (traceCoefficient (R := ℤ) ell verificationTerms i (sourceWeight ell i - n) : F)
  else 0

theorem source_trace_coefficient (ell verificationTerms i n : Nat) :
    (sourceTracePolynomial (F := F) ell verificationTerms i).coeff n =
      sourceTraceCell ell verificationTerms i n := by
  by_cases inside : n ≤ sourceWeight ell i
  · unfold sourceTracePolynomial
    rw [finsetSum_coeff]
    rw [Finset.sum_eq_single (sourceWeight ell i - n)]
    · simp [sourceTraceCell, inside, Nat.sub_sub_self inside]
    · intro k member different
      have within : k ≤ sourceWeight ell i := by
        have bound := Finset.mem_range.mp member
        omega
      have exponent : sourceWeight ell i - k ≠ n := by omega
      simp [coeff_monomial, exponent]
    · intro missing
      exact (missing (Finset.mem_range.mpr (by omega))).elim
  · rw [sourceTraceCell, ite_eq_right inside]
    exact coeff_eq_zero_of_natDegree_lt (lt_of_le_of_lt (source_trace_degree ell verificationTerms i)
      (by omega))

theorem source_host_coefficient_correct (ell verificationTerms i n : Nat) [NeZero ell] :
    hostCoefficient (sourceWeight ell) (sourceTraceCell ell verificationTerms) i n =
      (polynomialRecover (sourceTracePolynomial (F := F) ell verificationTerms) i).coeff n := by
  have cells : sourceTraceCell (F := F) ell verificationTerms =
      (fun i n => (sourceTracePolynomial (F := F) ell verificationTerms i).coeff n) := by
    funext i n
    exact (source_trace_coefficient ell verificationTerms i n).symm
  rw [cells]
  exact host_coefficient_eq_polynomial _ _ (source_trace_degree ell verificationTerms)
    (source_weight_add ell) i n

noncomputable def hostFiber (ell verificationTerms : Nat) (y : F) : F[X] :=
  ∑ g ∈ Finset.range (ell + 2), Polynomial.monomial g
    (∑ n ∈ Finset.range (sourceWeight ell (ell + 1 - g) + 1),
      hostCoefficient (sourceWeight ell) (sourceTraceCell ell verificationTerms) (ell + 1 - g) n * y ^ n)

theorem host_fiber_eq_universal_fiber (ell verificationTerms : Nat) [NeZero ell] (y : F) :
    hostFiber ell verificationTerms y = SEAEtaUniversalNewton59.fiber ell verificationTerms y := by
  unfold hostFiber SEAEtaUniversalNewton59.fiber SEAEtaNewton.assemble
  apply Finset.sum_congr rfl
  intro g _
  congr 1
  simp_rw [source_host_coefficient_correct]
  have degree := polynomial_recover_degree (sourceWeight ell)
    (sourceTracePolynomial (F := F) ell verificationTerms) (source_trace_degree ell verificationTerms)
    (source_weight_add ell) (ell + 1 - g)
  rw [← Polynomial.eval_eq_sum_range' (Nat.lt_succ_of_le degree) y,
    polynomial_recover_evaluation]
  simp only [source_trace_evaluation]

theorem complex_host_fiber_is_actual_norm (zeta : ℂˣ) (ell verificationTerms : Nat) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell) (z : UpperHalfPlane) :
    hostFiber ell verificationTerms (SEAEtaJAnalytic.analyticJQuotient z) =
      ∏ index : Option (Fin ell),
        (Polynomial.X - Polynomial.C (SEAEtaAnalyticNorm.conjugate ell z index)) := by
  rw [host_fiber_eq_universal_fiber]
  exact SEAEtaUniversalNewton59.complex_fiber_is_actual_norm
    zeta ell verificationTerms prime primitive z

theorem prime_field_host_fiber_is_integral_specialization
    (p ell verificationTerms : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    (large : ell + 1 < p) (x y : ZMod p) :
    Polynomial.eval x (hostFiber ell verificationTerms y) =
      SEAEtaUniversalNewton59.evaluation x y (((ell + 1).factorial : ZMod p)⁻¹)
        (SEAEtaUniversalNewton59.relation ell verificationTerms) := by
  rw [host_fiber_eq_universal_fiber]
  exact (SEAEtaUniversalNewton59.prime_field_relation_value p ell verificationTerms large x y).symm

end Cryptopals.SEAEtaPolynomialNewtonLoop59
