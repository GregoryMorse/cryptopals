import SEAEtaFiniteGeneratorBridge
import SEAEtaNewton
import Mathlib.Tactic

/-! The complete eta trace is the power sum of its explicit analytic
conjugates. Newton recovery therefore yields their actual norm polynomial,
with the finite generator supplying every coefficient of that norm. This
does not yet identify the conjugates with cyclic-isogeny fibers. -/
namespace Cryptopals.SEAEtaAnalyticNorm

open SEAEtaFiniteGeneratorBridge SEAEtaNewton
open UpperHalfPlane hiding I

noncomputable def conjugate (ell : ℕ) (z : ℍ) : Option (Fin ell) → ℂ
  | none => SEAEtaFricke.analyticEtaQuotient
      (-1 / ((ell : ℂ) * (z : ℂ))) ell (SEAEtaParameters.sourceS ell)
  | some r => SEAEtaFricke.analyticEtaQuotient
      (((z : ℂ) + (r : ℕ)) / ell) ell (SEAEtaParameters.sourceS ell)

theorem power_sum_eq_trace (ell i : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (z : ℍ) :
    powerSum (conjugate ell z) i =
      SEAEtaTraceDescent.frickeTrace ell i z := by
  rw [SEAEtaCosetTraceBridge.fricke_trace_eq_proposed ell i prime z,
    SEAEtaTraceDescent.proposed_coset_sum_eq_analytic]
  simp only [powerSum, Fintype.sum_option, conjugate,
    SEAEtaAnalyticPowerSum.exceptionalValue,
    SEAEtaAnalyticPowerSum.ordinarySum]
  rw [Finset.sum_fin_eq_sum_range]
  have sums :
      (∑ r ∈ Finset.range ell,
        if h : r < ell then
          (SEAEtaFricke.analyticEtaQuotient
            (((z : ℂ) + r) / ell) ell (SEAEtaParameters.sourceS ell))^i
        else 0) =
      ∑ r ∈ Finset.range ell,
        (SEAEtaFricke.analyticEtaQuotient
          (((z : ℂ) + r) / ell) ell (SEAEtaParameters.sourceS ell))^i := by
    apply Finset.sum_congr rfl
    intro r hr
    simp [Finset.mem_range.mp hr]
  rw [sums]
  abel

theorem denominators_nonzero (ell : ℕ) :
    ∀ k : ℕ, 0 < k → k ≤ ell+1 → (k : ℂ) ≠ 0 := by
  intro k positive _
  exact_mod_cast Nat.ne_of_gt positive

theorem assembled_trace_eq_conjugate_norm (ell : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (z : ℍ) :
    SEAEtaNewton.assemble
      (fun i => SEAEtaTraceDescent.frickeTrace ell i z) (ell+1) =
        ∏ r : Option (Fin ell), (Polynomial.X-Polynomial.C (conjugate ell z r)) := by
  have degree : Fintype.card (Option (Fin ell)) = ell+1 := by simp
  rw [← degree]
  have powers : (fun i => SEAEtaTraceDescent.frickeTrace ell i z) =
      powerSum (conjugate ell z) := by
    funext i
    exact (power_sum_eq_trace ell i prime z).symm
  rw [powers]
  exact assembled_norm (conjugate ell z)
    (by simpa only [degree] using denominators_nonzero ell)

theorem recover_congr_prefix (a b : ℕ → ℂ) (N : ℕ)
    (same : ∀ i ≤ N, a i = b i) :
    ∀ n ≤ N, recover a n = recover b n := by
  intro n
  induction n using Nat.strong_induction_on with
  | h n ih =>
      intro bound
      cases n with
      | zero => simp [recover]
      | succ m =>
          simp only [recover]
          congr 1
          congr 1
          apply Finset.sum_congr rfl
          intro j _
          rw [ih j j.isLt (by omega), same (m+1-j) (by omega)]

theorem assemble_congr_prefix (a b : ℕ → ℂ) (N : ℕ)
    (same : ∀ i ≤ N, a i = b i) :
    assemble a N = assemble b N := by
  unfold assemble
  apply Finset.sum_congr rfl
  intro j hj
  rw [recover_congr_prefix a b N same (N-j) (by omega)]

theorem assembled_finite_generator_eq_conjugate_norm
    (zeta : ℂˣ) (ell verificationTerms : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell) (z : ℍ) :
    SEAEtaNewton.assemble
      (fun i => ∑ k ∈ Finset.range (SEAEtaPolynomialSeries.sourceWeight ell i+1),
        finiteExtractedCoefficient zeta ell i verificationTerms k *
          (SEAEtaJAnalytic.analyticJQuotient z)^(
            SEAEtaPolynomialSeries.sourceWeight ell i-k)) (ell+1) =
      ∏ r : Option (Fin ell), (Polynomial.X-Polynomial.C (conjugate ell z r)) := by
  rw [assemble_congr_prefix _ _ (ell+1) (by
    intro i stage
    exact (source_trace_eq_finite_generator zeta ell i verificationTerms
      prime primitive stage z).symm)]
  exact assembled_trace_eq_conjugate_norm ell prime z

theorem finite_generator_conjugate_is_root
    (zeta : ℂˣ) (ell verificationTerms : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (z : ℍ) (r : Option (Fin ell)) :
    Polynomial.IsRoot
      (SEAEtaNewton.assemble
        (fun i => ∑ k ∈ Finset.range (SEAEtaPolynomialSeries.sourceWeight ell i+1),
          finiteExtractedCoefficient zeta ell i verificationTerms k *
            (SEAEtaJAnalytic.analyticJQuotient z)^(
              SEAEtaPolynomialSeries.sourceWeight ell i-k)) (ell+1))
      (conjugate ell z r) := by
  rw [assembled_finite_generator_eq_conjugate_norm zeta ell verificationTerms
    prime primitive z]
  simp [Polynomial.IsRoot, Polynomial.eval_prod]
  cases r with
  | none => left; simp
  | some s =>
      right
      exact Finset.prod_eq_zero (Finset.mem_univ s) (by simp)

end Cryptopals.SEAEtaAnalyticNorm
