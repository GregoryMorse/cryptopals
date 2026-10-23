import SEAEtaPartialCalculus59
import SEAEtaModularDerivatives59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! A genuine bivariate polynomial computed from the finite eta generator,
not a relation supplied with its roots. Evaluating its coefficient-level
Newton recurrence gives exactly the proved scalar norm. -/
namespace Cryptopals.SEAEtaGeneratedRelation59

open MvPolynomial Polynomial SEAEtaPartialCalculus59
open SEAEtaFiniteGeneratorBridge SEAEtaLogDerivative59 SEAEtaModularDerivatives59

noncomputable def symbolicRecover
    (sums : Nat → MvPolynomial (Fin 2) ℂ) : Nat → MvPolynomial (Fin 2) ℂ
  | 0 => 1
  | n + 1 =>
      -(∑ j : Fin (n + 1), symbolicRecover sums j * sums (n + 1 - j)) *
        MvPolynomial.C ((n + 1 : ℕ) : ℂ)⁻¹
termination_by n => n
decreasing_by exact j.isLt

theorem symbolic_recover_value (sums : Nat → MvPolynomial (Fin 2) ℂ)
    (x y : ℂ) (n : Nat) :
    value (symbolicRecover sums n) x y =
      SEAEtaNewton.recover (fun i => value (sums i) x y) n := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    cases n with
    | zero => simp [symbolicRecover, value, SEAEtaNewton.recover]
    | succ n =>
      simp only [symbolicRecover, SEAEtaNewton.recover, value, map_mul,
        map_neg, map_sum, MvPolynomial.eval_C]
      rw [div_eq_mul_inv]
      congr 2
      apply Finset.sum_congr rfl
      intro j _
      exact congrArg (fun c => c * value (sums (n + 1 - j)) x y)
        (ih j j.isLt)

noncomputable def tracePolynomial (zeta : ℂˣ) (ell verificationTerms i : Nat) :
    MvPolynomial (Fin 2) ℂ :=
  ∑ k ∈ Finset.range (SEAEtaPolynomialSeries.sourceWeight ell i + 1),
    MvPolynomial.C (finiteExtractedCoefficient zeta ell i verificationTerms k) *
      MvPolynomial.X 1 ^ (SEAEtaPolynomialSeries.sourceWeight ell i - k)

noncomputable def relation (zeta : ℂˣ) (ell verificationTerms : Nat) :
    MvPolynomial (Fin 2) ℂ :=
  ∑ i ∈ Finset.range (ell + 2),
    symbolicRecover (tracePolynomial zeta ell verificationTerms) (ell + 1 - i) *
      MvPolynomial.X 0 ^ i

theorem trace_polynomial_value (zeta : ℂˣ) (ell verificationTerms i : Nat) (x y : ℂ) :
    value (tracePolynomial zeta ell verificationTerms i) x y =
      ∑ k ∈ Finset.range (SEAEtaPolynomialSeries.sourceWeight ell i + 1),
        finiteExtractedCoefficient zeta ell i verificationTerms k *
          y ^ (SEAEtaPolynomialSeries.sourceWeight ell i - k) := by
  simp [tracePolynomial, value]

theorem generated_relation_value (zeta : ℂˣ) (ell verificationTerms : Nat) (x y : ℂ) :
    value (relation zeta ell verificationTerms) x y =
      Polynomial.eval x (SEAEtaNewton.assemble
        (fun i => ∑ k ∈ Finset.range (SEAEtaPolynomialSeries.sourceWeight ell i + 1),
          finiteExtractedCoefficient zeta ell i verificationTerms k *
            y ^ (SEAEtaPolynomialSeries.sourceWeight ell i - k)) (ell + 1)) := by
  simp only [relation, value, map_sum, map_mul, map_pow, MvPolynomial.eval_X,
    ↓reduceIte, SEAEtaNewton.assemble, Polynomial.eval_finsetSum, Polynomial.eval_monomial]
  apply Finset.sum_congr rfl
  intro i _
  change value (symbolicRecover (tracePolynomial zeta ell verificationTerms)
    (ell + 1 - i)) x y * x ^ i = _
  rw [symbolic_recover_value]
  simp only [trace_polynomial_value]

theorem actual_conjugate_is_generated_root (zeta : ℂˣ)
    (ell verificationTerms : Nat) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane) :
    value (relation zeta ell verificationTerms)
      (complexConjugate ell index z) (jFunction z) = 0 := by
  rw [generated_relation_value, complex_conjugate_agrees, j_agrees]
  exact SEAEtaAnalyticNorm.finite_generator_conjugate_is_root
    zeta ell verificationTerms prime primitive z index

end Cryptopals.SEAEtaGeneratedRelation59
