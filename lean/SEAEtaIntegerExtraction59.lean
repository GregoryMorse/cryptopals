import SEAEtaIntegerFieldBridge59
import SEAEtaWeightedSource59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The completed integer Newton rows feed the literal descending j solve.
Every retained residual is zero, including the positive cells beyond the
pole degree. No successful residual check or coefficient sample is input. -/
namespace Cryptopals.SEAEtaIntegerExtraction59

open SEAEtaIntegerSource59 SEAEtaIntegerFieldBridge59 SEAEtaWeightedSource59
open SEAEtaFiniteGeneratorBridge SEAEtaGeneratedRelation59 SEAEtaPolynomialSeries
open SEAEtaJExtraction SEAEtaJUnit SEAEtaJTriangular SEAEtaWeightedPolynomial59
open SEAEtaPolynomialNewtonLoop59 SEAEtaCoefficientNaturality59

noncomputable def integerCoefficients (ell terms : Nat) [NeZero ell] : Nat → Nat → Int :=
  sourceCoefficient ell (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell)
    (sourcePrecision ell terms) (NeZero.pos ell)

noncomputable def extractedIntegerRow (ell terms : Nat) [NeZero ell] (i : Nat) : Nat → Int :=
  extractedPrefix (jUnitCoefficient (R := Int)) (integerCoefficients ell terms i)
    (sourceWeight ell i) (sourceWeight ell i+1)

theorem integer_coefficients_match_field {F : Type*} [Field F]
    (ell terms : Nat) [NeZero ell]
    (denominators : ∀ k : Nat, 0<k → k≤ell+1 → (k:F)≠0)
    (i n : Nat) (stage : i≤ell+1) (inside : n<sourcePrecision ell terms) :
    (integerCoefficients ell terms i n:F)=sourceWeightedStream ell terms i n :=
  integer_source_matches_field ell (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell)
    (sourcePrecision ell terms) (NeZero.pos ell) denominators i stage n inside

theorem integer_extraction_matches_field {F : Type*} [Field F]
    (ell terms : Nat) [NeZero ell]
    (denominators : ∀ k : Nat, 0<k → k≤ell+1 → (k:F)≠0)
    (i k : Nat) (stage : i≤ell+1) :
    (extractedIntegerRow ell terms i k:F)=weightedHostCoefficient ell terms i k := by
  let f := Int.castRingHom F
  change f (extractedIntegerRow ell terms i k)=_
  rw [extractedIntegerRow,extracted_prefix_map]
  have unitMap : (fun n => f (jUnitCoefficient (R := Int) n))=jUnitCoefficient (R := F) :=
    funext (j_unit_map f)
  rw [unitMap]
  have fits : sourceWeight ell i+1≤sourcePrecision ell terms :=
    Nat.succ_le_of_lt (source_precision_covers_weight ell i terms (NeZero.pos ell) stage)
  have same := SEAEtaFiniteNewtonLoop.extracted_prefix_eq_of_target_prefix
    (jUnitCoefficient (R := F)) (fun n => f (integerCoefficients ell terms i n))
    (sourceWeightedStream (F := F) ell terms i) (sourceWeight ell i) (sourceWeight ell i+1)
    (fun n before => integer_coefficients_match_field ell terms denominators i n stage (by omega))
  exact congrFun same k

theorem integer_extracted_row_matches_polynomial {F : Type*} [Field F]
    (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell)
    (denominators : ∀ k : Nat, 0<k → k≤ell+1 → (k:F)≠0)
    (i k : Nat) (stage : i≤ell+1) :
    (extractedIntegerRow ell terms i k:F) =
      descending (polynomialRecover (sourceTracePolynomial ell terms) i) (sourceWeight ell i) k := by
  rw [integer_extraction_matches_field ell terms denominators i k stage]
  by_cases within : k≤sourceWeight ell i
  · exact weighted_host_coefficient_correct zeta ell terms i k Fact.out primitive stage within
  · rw [descending,ite_eq_right within]
    exact extracted_future_zero _ _ _ _ _ (by omega)

theorem integer_normalized_cell (zeta : Complexˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (i n : Nat) (stage : i≤ell+1) (inside : n<sourcePrecision ell terms) :
    normalizedPolynomialCell (jUnitCoefficient (R := Int)) (extractedIntegerRow ell terms i)
      (sourceWeight ell i) n = integerCoefficients ell terms i n := by
  let f := Int.castRingHom Complex
  have denominators (k : Nat) (positive : 0<k) (_ : k≤ell+1) : (k:Complex)≠0 :=
    Nat.cast_ne_zero.mpr (by omega)
  have unitMap : (fun k => f (jUnitCoefficient (R := Int) k))=jUnitCoefficient (R := Complex) :=
    funext (j_unit_map f)
  have rowMap : (fun k => f (extractedIntegerRow ell terms i k)) =
      descending (polynomialRecover (sourceTracePolynomial (F := Complex) ell terms) i) (sourceWeight ell i) := by
    funext k
    exact integer_extracted_row_matches_polynomial zeta ell terms primitive denominators i k stage
  apply Int.cast_injective (α := Complex)
  change f _=f _
  rw [normalized_cell_map,unitMap,rowMap]
  change normalizedPolynomialCell (jUnitCoefficient (R := Complex))
    (descending (polynomialRecover (sourceTracePolynomial ell terms) i) (sourceWeight ell i))
      (sourceWeight ell i) n=(integerCoefficients ell terms i n:Complex)
  rw [integer_coefficients_match_field ell terms denominators i n stage inside]
  have encoded := source_weighted_stream_eq_encoding (F := Complex) zeta ell terms i n
    Fact.out primitive stage inside
  rw [encode_coefficient] at encoded
  exact encoded.symm

theorem integer_retained_residual_zero (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (i n : Nat) (stage : i≤ell+1) (inside : n<sourcePrecision ell terms) :
    integerCoefficients ell terms i n-
      normalizedPolynomialCell (jUnitCoefficient (R := Int)) (extractedIntegerRow ell terms i)
        (sourceWeight ell i) n=0 := by
  let z := Complex.exp (2*Real.pi*Complex.I/(ell:Complex))
  let zeta : Complexˣ := Units.mk0 z (Complex.exp_ne_zero _)
  have primitive : IsPrimitiveRoot zeta ell := IsPrimitiveRoot.coe_units_iff.mp
    (Complex.isPrimitiveRoot_exp ell (NeZero.ne ell))
  exact sub_eq_zero.mpr (integer_normalized_cell zeta ell terms primitive i n stage inside).symm

theorem field_retained_residual_zero {F : Type*} [Field F]
    (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (denominators : ∀ k : Nat, 0<k → k≤ell+1 → (k:F)≠0)
    (i n : Nat) (stage : i≤ell+1) (inside : n<sourcePrecision ell terms) :
    sourceWeightedStream (F := F) ell terms i n-
      normalizedPolynomialCell (jUnitCoefficient (R := F)) (weightedHostCoefficient ell terms i)
        (sourceWeight ell i) n=0 := by
  let f := Int.castRingHom F
  have unitMap : (fun k => f (jUnitCoefficient (R := Int) k))=jUnitCoefficient (R := F) :=
    funext (j_unit_map f)
  have rowMap : (fun k => f (extractedIntegerRow ell terms i k))=weightedHostCoefficient (F := F) ell terms i :=
    funext (fun k => integer_extraction_matches_field ell terms denominators i k stage)
  have zero := congrArg f (integer_retained_residual_zero ell terms i n stage inside)
  rw [map_sub,map_zero,normalized_cell_map,unitMap,rowMap] at zero
  change (integerCoefficients ell terms i n:F)-
    normalizedPolynomialCell (jUnitCoefficient (R := F)) (weightedHostCoefficient ell terms i)
      (sourceWeight ell i) n=0 at zero
  rw [integer_coefficients_match_field ell terms denominators i n stage inside] at zero
  exact zero

theorem literal_integer_residual_zero (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (i n : Nat) (stage : i≤ell+1) (inside : n<sourcePrecision ell terms) :
    integerCoefficients ell terms i n-
      (∑ k ∈ Finset.range (n+1), extractedIntegerRow ell terms i k *
        SEAEtaPowerStreams.finitePowerStream
          (sourceBinaryJUnitCell (R := Int) (sourcePrecision ell terms))
          (sourcePrecision ell terms) (sourceWeight ell i-k) (n-k))=0 := by
  rw [source_binary_j_extraction_cell (sourcePrecision ell terms) (sourceWeight ell i) n
    (extractedIntegerRow ell terms i) (by omega) inside]
  exact integer_retained_residual_zero ell terms i n stage inside

end Cryptopals.SEAEtaIntegerExtraction59
