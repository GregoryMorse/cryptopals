import SEAEtaIntegerPolynomial59
import SEAEtaHostFiberBridge

set_option autoImplicit false
set_option maxHeartbeats 2000000

/-! Both native eta generators, their optional integer route, and the
polynomial-first alternative produce the same complete serialized fiber.
Exact divisions and retained residual checks are derived, not receipts. -/
namespace Cryptopals.SEAEtaGeneratedRows59

open Polynomial SEAEtaIntegerExtraction59 SEAEtaIntegerPolynomial59
open SEAEtaRelationSpecialization SEAEtaHostFiberBridge SEAEtaPolynomialSeries
open SEAEtaPolynomialNewtonLoop59 SEAEtaWeightedPolynomial59 SEAEtaWeightedSource59
open SEAEtaFiniteGeneratorBridge SEAEtaJExtraction
open SEAEtaHostSpecialize

theorem integer_row_maps_to_polynomial_coeff {F : Type*} [Field F]
    (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell)
    (denominators : ∀ k : Nat, 0 < k → k ≤ ell+1 → (k:F)≠0)
    (i n : Nat) (stage : i ≤ ell+1) :
    (integerRow ell (integerCoefficients ell terms) i n:F)=
      (polynomialRecover (sourceTracePolynomial ell terms) i).coeff n := by
  by_cases inside : n ≤ sourceWeight ell i
  · rw [integerRow_eq_extract ell _ i n inside]
    change (extractedIntegerRow ell terms i (sourceWeight ell i-n):F)=_
    have cell := integer_extracted_row_matches_polynomial zeta ell terms primitive denominators
      i (sourceWeight ell i-n) stage
    simpa only [descending,Nat.sub_le,ite_true,Nat.sub_sub_self inside] using cell
  · have outside : i*SEAEtaParameters.sourceV ell/ell < n := Nat.lt_of_not_ge inside
    rw [integerRow_outside ell _ i n outside]
    simp only [Int.cast_zero]
    symm
    exact coeff_eq_zero_of_natDegree_lt
      (lt_of_le_of_lt (polynomial_recover_degree (sourceWeight ell)
        (sourceTracePolynomial ell terms) (source_trace_degree ell terms)
        (source_weight_add ell) i) (by omega))

theorem integer_row_eq_polynomial_first (zeta : Complexˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (i n : Nat) (stage : i ≤ ell+1) :
    integerRow ell (integerCoefficients ell terms) i n=(rowPolynomial ell terms i).coeff n := by
  have denominators (k : Nat) (positive : 0 < k) (_ : k ≤ ell+1) : (k:Complex)≠0 :=
    Nat.cast_ne_zero.mpr (by omega)
  apply Int.cast_injective (α := Complex)
  rw [integer_row_maps_to_polynomial_coeff zeta ell terms primitive denominators i n stage]
  have mapped := congrArg (fun P : Complex[X] => P.coeff n)
    (row_polynomial_map zeta ell terms primitive denominators i stage)
  simp only [Polynomial.coeff_map] at mapped
  change ((rowPolynomial ell terms i).coeff n:Complex)=_ at mapped
  exact mapped.symm

theorem integer_row_cast_eq_field_row (p ell terms : Nat) [Fact (Nat.Prime p)]
    [NeZero ell] (large : ell+1 < p) (i n : Nat) (stage : i ≤ ell+1) :
    (integerRow ell (integerCoefficients ell terms) i n:ZMod p)=fieldRow p ell terms i n := by
  by_cases inside : n ≤ sourceWeight ell i
  · rw [integerRow_eq_extract ell _ i n inside]
    change (extractedIntegerRow ell terms i (sourceWeight ell i-n):ZMod p)=_
    rw [integer_extraction_matches_field ell terms
      (SEAEtaNewton.prime_field_denominators p (ell+1) large) _ _ stage]
    simp only [fieldRow,show n ≤ i*SEAEtaParameters.sourceV ell/ell from inside,ite_true]
    rfl
  · have outside : i*SEAEtaParameters.sourceV ell/ell < n := Nat.lt_of_not_ge inside
    rw [integerRow_outside ell _ i n outside]
    simp only [Int.cast_zero,fieldRow,show ¬n ≤ i*SEAEtaParameters.sourceV ell/ell from inside,ite_false]

theorem assembled_integer_fiber_eq_universal {F : Type*} [Field F]
    (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell)
    (denominators : ∀ k : Nat, 0 < k → k ≤ ell+1 → (k:F)≠0) (j : F) :
    assembledFiber (ell+1) (sourceWidth ell)
      (fun i n => (integerRow ell (integerCoefficients ell terms) i n:F)) j=
      SEAEtaUniversalNewton59.fiber ell terms j := by
  rw [← host_fiber_eq_universal_fiber]
  unfold assembledFiber hostFiber
  rw [← Finset.sum_range_reflect
    (fun g => monomial g (∑ n ∈ Finset.range (sourceWeight ell (ell+1-g)+1),
      hostCoefficient (sourceWeight ell) (sourceTraceCell ell terms) (ell+1-g) n*j^n))
    (ell+2)]
  apply Finset.sum_congr rfl
  intro i member
  have within : i ≤ ell+1 := by have := Finset.mem_range.mp member; omega
  rw [show ell+2-1-i=ell+1-i by omega,show ell+1-(ell+1-i)=i by omega]
  congr 1
  apply Finset.sum_congr rfl
  intro n _
  dsimp only
  rw [source_host_coefficient_correct,
    integer_row_maps_to_polynomial_coeff zeta ell terms primitive denominators i n within]

noncomputable def integerRows (ell terms : Nat) [NeZero ell] : List (List Int) :=
  storedRows (ell+1) (sourceWidth ell) (integerRow ell (integerCoefficients ell terms))

noncomputable def fieldRows (p ell terms : Nat) [Fact (Nat.Prime p)] : List (List Int) :=
  storedRows (ell+1) (sourceWidth ell) (fun i n => ((fieldRow p ell terms i n).val:Int))

noncomputable def generatedRows (p ell terms : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    (integerRelation : Bool) : List (List Int) :=
  if integerRelation then integerRows ell terms else fieldRows p ell terms

noncomputable def generatedCells (p ell terms : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    (integerRelation : Bool) (j : Int) : List Int :=
  specializeRows p j (generatedRows p ell terms integerRelation)

theorem serialized_integer_fiber {F : Type*} [Field F]
    (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell)
    (denominators : ∀ k : Nat, 0 < k → k ≤ ell+1 → (k:F)≠0) (j : F) :
    assembledFiber (ell+1) (sourceWidth ell)
      (fun i n => ((rowPolynomial ell terms i).coeff n:F)) j=
      SEAEtaUniversalNewton59.fiber ell terms j := by
  rw [← assembled_integer_fiber_eq_universal zeta ell terms primitive denominators j]
  unfold assembledFiber
  apply Finset.sum_congr rfl
  intro i member
  have within : i ≤ ell+1 := by have := Finset.mem_range.mp member; omega
  congr 1
  apply Finset.sum_congr rfl
  intro n _
  dsimp only
  rw [integer_row_eq_polynomial_first zeta ell terms primitive i n within]

theorem generated_cells_denote_fiber (p ell terms : Nat) [Fact (Nat.Prime p)]
    [NeZero ell] [Fact (Nat.Prime ell)] (large : ell+1 < p)
    (integerRelation : Bool) (j : Int) :
    SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p
      (generatedCells p ell terms integerRelation j))=
      SEAEtaUniversalNewton59.fiber ell terms (j:ZMod p) := by
  let z := Complex.exp (2*Real.pi*Complex.I/(ell:Complex))
  let zeta : Complexˣ := Units.mk0 z (Complex.exp_ne_zero _)
  have primitive : IsPrimitiveRoot zeta ell := IsPrimitiveRoot.coe_units_iff.mp
    (Complex.isPrimitiveRoot_exp ell (NeZero.ne ell))
  have integerFiber := assembled_integer_fiber_eq_universal zeta ell terms primitive
    (SEAEtaNewton.prime_field_denominators p (ell+1) large) (j:ZMod p)
  cases integerRelation with
  | true =>
    change SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p
      (specializeRows p j (integerRows ell terms)))=_
    rw [integerRows,source_rows_eq_field_fiber]
    exact integerFiber
  | false =>
    change SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p
      (specializeRows p j (fieldRows p ell terms)))=_
    rw [fieldRows,source_rows_eq_field_fiber]
    rw [← integerFiber]
    unfold assembledFiber
    apply Finset.sum_congr rfl
    intro i member
    have within : i ≤ ell+1 := by have := Finset.mem_range.mp member; omega
    congr 1
    apply Finset.sum_congr rfl
    intro n _
    simp only [Int.cast_natCast,ZMod.natCast_zmod_val]
    rw [integer_row_cast_eq_field_row p ell terms large i n within]

end Cryptopals.SEAEtaGeneratedRows59
