import SEAEtaCoefficientNaturality59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The complex analytic power sums have the actual finite generator's
integer j-polynomial coefficients. Root-of-unity filtering is eliminated
from the coefficient construction by the proved finite target-cell rule. -/
namespace Cryptopals.SEAEtaIntegralTrace59

open SEAEtaCoefficientNaturality59 SEAEtaFiniteGeneratorBridge SEAEtaGeneratedRelation59
open SEAEtaFiniteHostLoop SEAEtaTargetRowSpecialization SEAEtaExceptionalScale
open SEAEtaJExtraction SEAEtaJUnit SEAEtaPolynomialSeries

noncomputable def traceCoefficient {R : Type*} [CommRing R]
    (ell verificationTerms i : Nat) : Nat → R :=
  extractedPrefix (jUnitCoefficient (R := R))
    (finiteTargetCell (R := R) ell (SEAEtaParameters.sourceS ell)
      (SEAEtaParameters.sourceV ell) i (sourcePrecision ell verificationTerms))
    (sourceWeight ell i) (sourceWeight ell i + 1)

theorem trace_coefficient_map {R S : Type*} [CommRing R] [CommRing S]
    (f : R →+* S) (ell verificationTerms i k : Nat) :
    f (traceCoefficient (R := R) ell verificationTerms i k) =
      traceCoefficient (R := S) ell verificationTerms i k := by
  unfold traceCoefficient
  rw [extracted_prefix_map]
  have unitMap : (fun n => f (jUnitCoefficient (R := R) n)) = jUnitCoefficient (R := S) :=
    funext (j_unit_map f)
  have targetMap : (fun n => f (finiteTargetCell (R := R) ell
      (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell) i
        (sourcePrecision ell verificationTerms) n)) =
      finiteTargetCell (R := S) ell (SEAEtaParameters.sourceS ell)
        (SEAEtaParameters.sourceV ell) i (sourcePrecision ell verificationTerms) :=
    funext (finite_target_map f ell _ _ i _)
  rw [unitMap, targetMap]

theorem trace_coefficient_int_cast {R : Type*} [CommRing R]
    (ell verificationTerms i k : Nat) :
    (traceCoefficient (R := ℤ) ell verificationTerms i k : R) =
      traceCoefficient (R := R) ell verificationTerms i k :=
  trace_coefficient_map (Int.castRingHom R) ell verificationTerms i k

theorem finite_complex_target_eq_integer_cell (zeta : ℂˣ)
    (ell verificationTerms i n : Nat) (primitive : IsPrimitiveRoot zeta ell)
    (positive : 0 < ell) (inside : n < sourcePrecision ell verificationTerms) :
    finiteTargetCoefficient zeta ell i verificationTerms n =
      finiteTargetCell (R := ℂ) ell (SEAEtaParameters.sourceS ell)
        (SEAEtaParameters.sourceV ell) i (sourcePrecision ell verificationTerms) n := by
  unfold finiteTargetCoefficient
  dsimp only
  rw [source_scale_value]
  exact (host_row_eq_target_cell zeta ell _ _ i n
    (sourcePrecision ell verificationTerms) primitive positive inside).trans
      (finite_target_cell_eq_target_cell ell _ _ i _ n positive inside).symm

theorem complex_extracted_coefficient_eq_integral (zeta : ℂˣ)
    (ell verificationTerms i : Nat) [NeZero ell]
    (primitive : IsPrimitiveRoot zeta ell) (stage : i ≤ ell + 1) :
    finiteExtractedCoefficient zeta ell i verificationTerms =
      traceCoefficient (R := ℂ) ell verificationTerms i := by
  unfold finiteExtractedCoefficient traceCoefficient
  apply extracted_prefix_eq_of_target_prefix
  intro n before
  have covers : sourceWeight ell i < sourcePrecision ell verificationTerms := by
    simpa only [sourceWeight, sourcePrecision] using
      SEAEtaJTriangular.source_precision_covers_weight
        ell i verificationTerms (NeZero.pos ell) stage
  exact finite_complex_target_eq_integer_cell zeta ell verificationTerms i n primitive
    (NeZero.pos ell) (by omega)

theorem analytic_trace_eq_integer_polynomial (zeta : ℂˣ)
    (ell verificationTerms i : Nat) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (stage : i ≤ ell + 1) (z : UpperHalfPlane) :
    SEAEtaTraceDescent.frickeTrace ell i z =
      ∑ k ∈ Finset.range (sourceWeight ell i + 1),
        (traceCoefficient (R := ℤ) ell verificationTerms i k : ℂ) *
          SEAEtaJAnalytic.analyticJQuotient z ^ (sourceWeight ell i - k) := by
  rw [source_trace_eq_finite_generator zeta ell i verificationTerms prime primitive stage z,
    complex_extracted_coefficient_eq_integral zeta ell verificationTerms i primitive stage]
  apply Finset.sum_congr rfl
  intro k _
  rw [trace_coefficient_int_cast]

noncomputable def integerTracePolynomial (ell verificationTerms i : Nat) :
    MvPolynomial (Fin 2) ℤ :=
  ∑ k ∈ Finset.range (sourceWeight ell i + 1),
    MvPolynomial.C (traceCoefficient (R := ℤ) ell verificationTerms i k) *
      MvPolynomial.X 1 ^ (sourceWeight ell i - k)

theorem integer_trace_polynomial_complex (zeta : ℂˣ)
    (ell verificationTerms i : Nat) [NeZero ell]
    (primitive : IsPrimitiveRoot zeta ell) (stage : i ≤ ell + 1) :
    MvPolynomial.map (Int.castRingHom ℂ) (integerTracePolynomial ell verificationTerms i) =
      tracePolynomial zeta ell verificationTerms i := by
  simp only [integerTracePolynomial, tracePolynomial, map_sum, map_mul, map_pow,
    MvPolynomial.map_C, MvPolynomial.map_X]
  apply Finset.sum_congr rfl
  intro k _
  rw [complex_extracted_coefficient_eq_integral zeta ell verificationTerms i primitive stage]
  exact congrArg (fun c : ℂ => MvPolynomial.C c *
    MvPolynomial.X 1 ^ (sourceWeight ell i - k))
      (trace_coefficient_map (Int.castRingHom ℂ) ell verificationTerms i k)

end Cryptopals.SEAEtaIntegralTrace59
