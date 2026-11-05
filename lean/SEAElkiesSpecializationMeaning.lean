import SEAElkiesGeneratedSpecializationWork
import SEAEtaHostFiberBridge
import SEAEtaAnalyticTwists

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1800000

/-! The computed specialized array is the universal eta norm fiber, for
both integral/reduced generators and both Newton orders. Its literal top
coefficient, canonical length and exact degree derive monicity without
assuming a favorable root or splitting pattern. -/
namespace Cryptopals.SEAElkiesSpecializationMeaning

open Polynomial SchoofTorsionRing SchoofIntBridge SEAEtaNewtonLayout
open SEAElkiesGeneratedSpecializationWork

theorem coefficient_getD {R : Type*} [CommRing R] (values : List R) (index : Nat) :
    (fromCoefficients values).coeff index=values.getD index 0 := by
  by_cases inside : index < values.length
  · rw [fromCoefficients_coeff_in_range values index inside,List.getD_eq_getElem _ _ inside]
    rfl
  · rw [fromCoefficients_coeff_outside values index (by omega),List.getD_eq_default _ _ (by omega)]

theorem cast_getD (p : Nat) (values : List Int) (index : Nat) :
    (castCoefficients p values).getD index 0=(values.getD index 0 : ZMod p) := by
  induction values generalizing index with
  | nil => simp only [castCoefficients,List.getD_nil,Int.cast_zero]
  | cons head tail ih =>
      cases index with
      | zero => rfl
      | succ index => exact ih index

theorem row_polynomial (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (x : Nat) (inside : x ≤ ell+1) :
    fromCoefficients (castCoefficients p
      ((SEAElkiesRelationWork.relation csharp p ell integerRelation verification route).coefficients.getD x []))=
      (SEAEtaIntegerPolynomial59.rowPolynomial ell verification (ell+1-x)).map (Int.castRingHom (ZMod p)) := by
  ext n
  rw [coefficient_getD,cast_getD,Polynomial.coeff_map]
  exact (SEAElkiesRelationWork.field_spec csharp p ell three strict integerRelation verification route).2 x inside n

theorem row_evaluation (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (j : Int) (x : Nat) (inside : x ≤ ell+1) :
    Polynomial.eval (j : ZMod p) (fromCoefficients (castCoefficients p
      ((SEAElkiesRelationWork.relation csharp p ell integerRelation verification route).coefficients.getD x [])))=
      SEAEtaNewton.recover (fun i => SEAEtaUniversalNewton59.traceValue ell verification i (j : ZMod p)) (ell+1-x) := by
  have : NeZero ell := ⟨by omega⟩
  have primitive : IsPrimitiveRoot (SEAEtaAnalyticTwists.rootUnit ell) ell := by
    apply IsPrimitiveRoot.coe_units_iff.mp
    simpa only [SEAEtaAnalyticTwists.root_unit_val] using SEAEtaAnalyticConjugates.root_primitive ell (by omega)
  have denominators : ∀ index : Nat,0 < index → index ≤ ell+1 → (index : ZMod p)≠0 := by
    intro index positive within zero
    have divides := (ZMod.natCast_eq_zero_iff index p).mp zero
    have lower := Nat.le_of_dvd positive divides
    have gap := SEAElkiesRelationInput.prime_gap p ell three strict
    omega
  rw [row_polynomial csharp p ell three strict integerRelation verification route x inside,
    SEAEtaIntegerPolynomial59.row_polynomial_map (SEAEtaAnalyticTwists.rootUnit ell) ell verification
      primitive denominators (ell+1-x) (by omega),SEAEtaPolynomialNewtonLoop59.polynomial_recover_evaluation]
  simp only [SEAEtaPolynomialNewtonLoop59.source_trace_evaluation]

theorem expected_polynomial (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) :
    fromCoefficients (castCoefficients p (expected csharp p ell integerRelation verification route j).coefficients)=
      SEAEtaUniversalNewton59.fiber ell verification (j : ZMod p) := by
  have : NeZero ell := ⟨by omega⟩
  have specialized := generated_specializer_returns csharp p ell integerRelation verification route j
  rw [SEAElkiesSpecializeWork.field_value csharp p j _ _ specialized]
  have count := SEAElkiesRelationWork.row_count csharp p ell three strict integerRelation verification route
  have rows : (SEAElkiesRelationWork.relation csharp p ell integerRelation verification route).coefficients.map
      (fun row => Polynomial.eval (j : ZMod p) (fromCoefficients (castCoefficients p row)))=
      List.ofFn (fun x : Fin (ell+2) => SEAEtaNewton.recover
        (fun i => SEAEtaUniversalNewton59.traceValue ell verification i (j : ZMod p)) (ell+1-x.val)) := by
    apply List.ext_getElem (by simp only [List.length_map,List.length_ofFn,count])
    intro x leftInside rightInside
    rw [List.getElem_map,List.getElem_ofFn]
    have inside : x < (SEAElkiesRelationWork.relation csharp p ell integerRelation verification route).coefficients.length := by
      simpa only [List.length_map] using leftInside
    have value := row_evaluation csharp p ell three strict integerRelation verification route j x (by omega)
    simpa only [List.getD_eq_getElem _ _ inside] using value
  rw [rows,SEAEtaHostFiberBridge.from_coefficients_ofFn,Polynomial.ofFn_eq_sum_monomial]
  unfold SEAEtaUniversalNewton59.fiber SEAEtaNewton.assemble
  exact Fin.sum_univ_eq_sum_range (fun x : Nat => Polynomial.monomial x
    (SEAEtaNewton.recover (fun i => SEAEtaUniversalNewton59.traceValue ell verification i (j : ZMod p)) (ell+1-x))) (ell+2)

theorem specialize_getD (p : Nat) (j : Int) (rows : List (List Int)) (index : Nat) :
    (SEAEtaHostSpecialize.specializeRows p j rows).getD index 0=
      SEAEtaHostSpecialize.specializeRow p j (rows.getD index []) := by
  induction rows generalizing index with
  | nil => simp only [SEAEtaHostSpecialize.specializeRows,List.map_nil,List.getD_nil,SEAEtaHostSpecialize.specializeRow]
  | cons row rest ih =>
      cases index with
      | zero => rfl
      | succ index => exact ih index

theorem top_integer_coefficient (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) :
    (expected csharp p ell integerRelation verification route j).coefficients.getD (ell+1) 0=1 := by
  change (SEAEtaHostSpecialize.specializeRows p j
    (SEAElkiesRelationWork.relation csharp p ell integerRelation verification route).coefficients).getD (ell+1) 0=1
  rw [specialize_getD,SEAElkiesRelationWork.leading_row csharp p ell three strict integerRelation verification route]
  simp only [SEAEtaHostSpecialize.specializeRow,mul_zero,add_zero]
  exact Int.emod_eq_of_lt (by decide) (by exact_mod_cast (Fact.out : Nat.Prime p).one_lt)

theorem expected_degree_monic (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int) :
    (fromCoefficients (castCoefficients p (expected csharp p ell integerRelation verification route j).coefficients)).natDegree=ell+1 ∧
      (fromCoefficients (castCoefficients p (expected csharp p ell integerRelation verification route j).coefficients)).Monic := by
  have count := (returned_bounds csharp p ell three strict integerRelation verification route j _
    (compute_returns csharp p ell three strict integerRelation verification route j)).1
  have arrayCount : (castCoefficients p (expected csharp p ell integerRelation verification route j).coefficients).length=ell+2 := by
    rw [castCoefficients_length,count]
  have upper := fromCoefficients_natDegree_lt_length
    (castCoefficients p (expected csharp p ell integerRelation verification route j).coefficients) (by omega)
  rw [arrayCount] at upper
  have top : (fromCoefficients (castCoefficients p
      (expected csharp p ell integerRelation verification route j).coefficients)).coeff (ell+1)=1 := by
    rw [coefficient_getD,cast_getD,top_integer_coefficient csharp p ell three strict integerRelation verification route,Int.cast_one]
  have degreeBound : (fromCoefficients (castCoefficients p
      (expected csharp p ell integerRelation verification route j).coefficients)).natDegree ≤ ell+1 := by omega
  exact ⟨Polynomial.natDegree_eq_of_le_of_coeff_ne_zero degreeBound (by rw [top]; exact one_ne_zero),
    Polynomial.monic_of_natDegree_le_of_coeff_eq_one (ell+1) degreeBound top⟩

theorem returned_polynomial (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (j : Int) (value : Value) (returned : (compute csharp p ell integerRelation verification route j).value=some value) :
    fromCoefficients (castCoefficients p value.coefficients)=SEAEtaUniversalNewton59.fiber ell verification (j : ZMod p) := by
  rw [returned_exact csharp p ell three strict integerRelation verification route j value returned]
  exact expected_polynomial csharp p ell three strict integerRelation verification route j

theorem returned_degree_monic (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (j : Int) (value : Value) (returned : (compute csharp p ell integerRelation verification route j).value=some value) :
    (fromCoefficients (castCoefficients p value.coefficients)).natDegree=ell+1 ∧
      (fromCoefficients (castCoefficients p value.coefficients)).Monic := by
  rw [returned_exact csharp p ell three strict integerRelation verification route j value returned]
  exact expected_degree_monic csharp p ell three strict integerRelation verification route j

end Cryptopals.SEAElkiesSpecializationMeaning
