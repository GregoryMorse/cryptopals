import SEAEtaTraceSeriesIdentity59
import SEAEtaWeightedPolynomial59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The default source order (weighted q-series Newton, then j extraction)
computes the same universal norm as the polynomial-first alternative.
All comparisons are confined to the actual allocated precision. -/
namespace Cryptopals.SEAEtaWeightedSource59

open Polynomial SEAEtaWeightedPolynomial59 SEAEtaPolynomialNewtonLoop59
open SEAEtaIntegralTrace59 SEAEtaFiniteGeneratorBridge SEAEtaPolynomialSeries
open SEAEtaJTriangular SEAEtaJExtraction SEAEtaJUnit SEAEtaFiniteHostLoop

variable {F : Type*} [Field F]

theorem source_trace_descending (ell terms i k : ℕ) :
    descending (sourceTracePolynomial (F := F) ell terms i) (sourceWeight ell i) k =
      traceCoefficient (R := F) ell terms i k := by
  unfold descending
  by_cases within : k ≤ sourceWeight ell i
  · rw [ite_eq_left within, source_trace_coefficient]
    simp only [sourceTraceCell, Nat.sub_le, ite_true, Nat.sub_sub_self within,
      trace_coefficient_int_cast]
  · rw [ite_eq_right within]
    symm
    exact extracted_future_zero _ _ _ _ k (by omega)

theorem source_trace_encoding (zeta : ℂˣ) (ell terms i n : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (stage : i ≤ ell+1) (inside : n < sourcePrecision ell terms) :
    finiteTargetCell (R := F) ell (SEAEtaParameters.sourceS ell)
        (SEAEtaParameters.sourceV ell) i (sourcePrecision ell terms) n =
      PowerSeries.coeff n (encode (jUnitCoefficient (R := F))
        (sourceTracePolynomial ell terms i) (sourceWeight ell i)) := by
  rw [encode_coefficient]
  have descendingEq : descending (sourceTracePolynomial (F := F) ell terms i)
      (sourceWeight ell i) = traceCoefficient (R := F) ell terms i :=
    funext (source_trace_descending ell terms i)
  rw [descendingEq]
  exact SEAEtaTraceSeriesIdentity59.ring_target_eq_normalized
    zeta ell terms i n prime primitive stage inside

theorem weighted_recover_eq_of_prefix (left right : ℕ → ℕ → F)
    (weights : ℕ → ℕ) (bound precision : ℕ)
    (same : ∀ a ≤ bound, ∀ n < precision, left a n = right a n) :
    ∀ i ≤ bound, ∀ n < precision,
      SEAEtaWeightedNewtonSpecialization.recover left weights i n =
        SEAEtaWeightedNewtonSpecialization.recover right weights i n := by
  intro i
  induction i using Nat.strong_induction_on with
  | h i earlier =>
    intro stage n inside
    cases i with
    | zero => simp only [SEAEtaWeightedNewtonSpecialization.recover]
    | succ i =>
      rw [SEAEtaWeightedNewtonSpecialization.recover,
        SEAEtaWeightedNewtonSpecialization.recover]
      congr 2
      apply Finset.sum_congr rfl
      intro j _
      dsimp only
      split_ifs with guard
      · apply Finset.sum_congr rfl
        intro k member
        have before : k < precision := by have := Finset.mem_range.mp member; omega
        rw [earlier j j.isLt (by omega) k before,
          same (i+1-j) (by omega) _ (by omega)]
      · rfl

noncomputable def sourceWeightedStream (ell terms : ℕ) : ℕ → ℕ → F :=
  SEAEtaWeightedNewtonSpecialization.recover
    (fun i => finiteTargetCell (R := F) ell (SEAEtaParameters.sourceS ell)
      (SEAEtaParameters.sourceV ell) i (sourcePrecision ell terms)) (sourceWeight ell)

theorem source_weighted_stream_eq_encoding (zeta : ℂˣ)
    (ell terms i n : ℕ) [NeZero ell] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (stage : i ≤ ell+1)
    (inside : n < sourcePrecision ell terms) :
    sourceWeightedStream (F := F) ell terms i n =
      PowerSeries.coeff n (encode (jUnitCoefficient (R := F))
        (polynomialRecover (sourceTracePolynomial ell terms) i) (sourceWeight ell i)) := by
  unfold sourceWeightedStream
  rw [weighted_recover_eq_of_prefix _
    (fun a k => PowerSeries.coeff k (encode (jUnitCoefficient (R := F))
      (sourceTracePolynomial ell terms a) (sourceWeight ell a)))
    (sourceWeight ell) (ell+1) (sourcePrecision ell terms)
    (fun a ha k hk => source_trace_encoding zeta ell terms a k prime primitive ha hk)
    i stage n inside]
  exact weighted_recover_eq_polynomial _ _ _ (by simp [sourceWeight])
    (source_trace_degree ell terms) (source_weight_add ell) i n

noncomputable def weightedHostCoefficient (ell terms i : ℕ) : ℕ → F :=
  extractedPrefix (jUnitCoefficient (R := F)) (sourceWeightedStream ell terms i)
    (sourceWeight ell i) (sourceWeight ell i+1)

/-- Descending extraction of the default weighted series recovers every
coefficient of the same Newton polynomial, without a residual premise. -/
theorem weighted_host_coefficient_correct (zeta : ℂˣ)
    (ell terms i k : ℕ) [NeZero ell] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (stage : i ≤ ell+1)
    (within : k ≤ sourceWeight ell i) :
    weightedHostCoefficient (F := F) ell terms i k =
      descending (polynomialRecover (sourceTracePolynomial ell terms) i) (sourceWeight ell i) k := by
  apply extracted_matches_polynomial _ _ _ _ (j_unit_constant (R := F)) _ k within
  intro n hn
  rw [source_weighted_stream_eq_encoding zeta ell terms i n prime primitive stage
    (lt_of_le_of_lt hn (by simpa only [sourcePrecision, sourceWeight] using
      source_precision_covers_weight ell i terms (NeZero.pos ell) stage)),
    encode_coefficient]

noncomputable def weightedHostFiber (ell terms : ℕ) (y : F) : F[X] :=
  ∑ g ∈ Finset.range (ell+2), Polynomial.monomial g
    (∑ k ∈ Finset.range (sourceWeight ell (ell+1-g)+1),
      weightedHostCoefficient ell terms (ell+1-g) k *
        y ^ (sourceWeight ell (ell+1-g)-k))

theorem descending_evaluation (p : F[X]) (w : ℕ) (degree : p.natDegree ≤ w) (y : F) :
    (∑ k ∈ Finset.range (w+1), descending p w k * y^(w-k)) = p.eval y := by
  rw [← Finset.sum_range_reflect]
  have sumEq : (∑ k ∈ Finset.range (w+1),
      descending p w (w+1-1-k) * y^(w-(w+1-1-k))) =
      ∑ k ∈ Finset.range (w+1), p.coeff k * y^k := by
    apply Finset.sum_congr rfl
    intro k member
    have within : k ≤ w := by have := Finset.mem_range.mp member; omega
    simp [descending, Nat.sub_sub_self within]
  rw [sumEq]
  exact (Polynomial.eval_eq_sum_range' (Nat.lt_succ_of_le degree) y).symm

theorem weighted_host_fiber_eq_universal_fiber (zeta : ℂˣ)
    (ell terms : ℕ) [NeZero ell] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (y : F) :
    weightedHostFiber ell terms y = SEAEtaUniversalNewton59.fiber ell terms y := by
  unfold weightedHostFiber SEAEtaUniversalNewton59.fiber SEAEtaNewton.assemble
  apply Finset.sum_congr rfl
  intro g member
  congr 1
  have stage : ell+1-g ≤ ell+1 := Nat.sub_le _ _
  have coeffEq :
      (∑ k ∈ Finset.range (sourceWeight ell (ell+1-g)+1),
        weightedHostCoefficient (F := F) ell terms (ell+1-g) k *
          y^(sourceWeight ell (ell+1-g)-k)) =
      ∑ k ∈ Finset.range (sourceWeight ell (ell+1-g)+1),
        descending (polynomialRecover (sourceTracePolynomial ell terms) (ell+1-g))
          (sourceWeight ell (ell+1-g)) k * y^(sourceWeight ell (ell+1-g)-k) := by
    apply Finset.sum_congr rfl
    intro k hk
    rw [weighted_host_coefficient_correct zeta ell terms (ell+1-g) k prime primitive
      stage (by have := Finset.mem_range.mp hk; omega)]
  rw [coeffEq, descending_evaluation _ _
    (polynomial_recover_degree (sourceWeight ell) (sourceTracePolynomial ell terms)
      (source_trace_degree ell terms) (source_weight_add ell) _) y,
    polynomial_recover_evaluation]
  simp only [source_trace_evaluation]

theorem weighted_and_polynomial_fibers_eq (zeta : ℂˣ)
    (ell terms : ℕ) [NeZero ell] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (y : F) :
    weightedHostFiber ell terms y = hostFiber ell terms y := by
  rw [weighted_host_fiber_eq_universal_fiber zeta ell terms prime primitive,
    host_fiber_eq_universal_fiber]

theorem complex_weighted_fiber_is_actual_norm (zeta : ℂˣ)
    (ell terms : ℕ) [NeZero ell] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (z : UpperHalfPlane) :
    weightedHostFiber ell terms (SEAEtaJAnalytic.analyticJQuotient z) =
      ∏ index : Option (Fin ell),
        (Polynomial.X - Polynomial.C (SEAEtaAnalyticNorm.conjugate ell z index)) := by
  rw [weighted_host_fiber_eq_universal_fiber zeta ell terms prime primitive]
  exact SEAEtaUniversalNewton59.complex_fiber_is_actual_norm
    zeta ell terms prime primitive z

theorem prime_field_weighted_fiber_is_integral_specialization (zeta : ℂˣ)
    (p ell terms : ℕ) [Fact (Nat.Prime p)] [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (large : ell+1 < p) (x y : ZMod p) :
    Polynomial.eval x (weightedHostFiber ell terms y) =
      SEAEtaUniversalNewton59.evaluation x y (((ell+1).factorial : ZMod p)⁻¹)
        (SEAEtaUniversalNewton59.relation ell terms) := by
  rw [weighted_host_fiber_eq_universal_fiber zeta ell terms prime primitive]
  exact (SEAEtaUniversalNewton59.prime_field_relation_value p ell terms large x y).symm

/-- The checked integer source's accepted divisions and finite extraction
produce these same coefficients after reduction.  Acceptance is explicit:
this theorem does not replace the separate integral-divisibility gate. -/
theorem checked_integer_source_coefficient_correct (zeta : ℂˣ)
    (p ell terms i k : ℕ) [Fact (Nat.Prime p)] [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (large : ell+1 < p) (coeff : ℕ → ℕ → ℤ)
    (base : ∀ n < sourcePrecision ell terms, coeff 0 n = if n = 0 then 1 else 0)
    (accepted : ∀ a n, 0 < a → a ≤ ell+1 → n < sourcePrecision ell terms →
      SEAEtaWeightedNewtonSpecialization.checkedDivide
        (-(SEAEtaPhase.hostNewtonTotal ell (SEAEtaParameters.sourceV ell) a
          (sourcePrecision ell terms) n
          (fun b c => finiteTargetCell (R := ℤ) ell (SEAEtaParameters.sourceS ell)
            (SEAEtaParameters.sourceV ell) b (sourcePrecision ell terms) c) coeff)) a =
        some (coeff a n))
    (stage : i ≤ ell+1) (within : k ≤ sourceWeight ell i) :
    ((extractedPrefix (jUnitCoefficient (R := ℤ)) (coeff i)
      (sourceWeight ell i) (sourceWeight ell i+1) k : ℤ) : ZMod p) =
      descending (polynomialRecover (sourceTracePolynomial ell terms) i)
        (sourceWeight ell i) k := by
  have fits : sourceWeight ell i+1 ≤ sourcePrecision ell terms := by
    have h := source_precision_covers_weight ell i terms (NeZero.pos ell) stage
    change i * SEAEtaParameters.sourceV ell / ell + 1 ≤ _
    exact Nat.succ_le_of_lt h
  have h := SEAEtaFiniteNewtonLoop.eta_finite_host_extracted_row p (ell+1) ell
    (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell)
    (sourcePrecision ell terms) i (sourceWeight ell i+1) k large (NeZero.pos ell)
    coeff base accepted stage fits
  change _ = weightedHostCoefficient (F := ZMod p) ell terms i k at h
  calc
    _ = weightedHostCoefficient (F := ZMod p) ell terms i k := by
      simpa only [sourceWeight] using h
    _ = _ := weighted_host_coefficient_correct zeta ell terms i k prime primitive stage within

end Cryptopals.SEAEtaWeightedSource59
