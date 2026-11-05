import SEAStoredBivariate
import SEAElkiesSpecializationMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Exact nested-polynomial reconstruction from the generated coefficient
specification. The identities hold coefficient by coefficient and commute
with ring maps, rather than relying on evaluation at finitely many points. -/
namespace Cryptopals.SEAStoredNorm

open Polynomial
open SchoofTorsionRing (fromCoefficients fromCoefficients_empty fromCoefficients_cons)

variable {R S : Type*} [CommRing R] [CommRing S]

noncomputable def norm (hom : Int→+*R) (ell verification : Nat) [NeZero ell] : Polynomial (Polynomial R) :=
  fromCoefficients (List.ofFn (fun index : Fin (ell+2) =>
    (SEAEtaIntegerPolynomial59.rowPolynomial ell verification (ell+1-index.val)).map hom))

theorem map_from_coefficients (hom : R→+*S) (values : List R) :
    (fromCoefficients values).map hom=fromCoefficients (values.map hom) := by
  induction values with
  | nil => simp only [fromCoefficients_empty,Polynomial.map_zero,List.map_nil]
  | cons value rest ih =>
      simp only [fromCoefficients_cons,Polynomial.map_add,Polynomial.map_C,Polynomial.map_mul,Polynomial.map_X,List.map_cons,ih]

theorem norm_map (hom : R→+*S) (coefficients : Int→+*R) (ell verification : Nat) [NeZero ell] :
    (norm coefficients ell verification).map (Polynomial.mapRingHom hom)=norm (hom.comp coefficients) ell verification := by
  unfold norm
  rw [map_from_coefficients]
  simp only [List.map_ofFn,Polynomial.coe_mapRingHom,Function.comp_def,Polynomial.map_map]

theorem nested_eq_norm (hom : Int→+*R) (ell verification : Nat) [NeZero ell] (rows : List (List Int))
    (spec : SEAEtaNormalizedCore.Spec hom ell verification rows) :
    SEAStoredBivariate.nested hom rows=norm hom ell verification := by
  have same : rows.map (fun row => fromCoefficients (row.map hom))=List.ofFn
      (fun index : Fin (ell+2) => (SEAEtaIntegerPolynomial59.rowPolynomial ell verification (ell+1-index.val)).map hom) := by
    apply List.ext_getElem (by simp only [List.length_map,List.length_ofFn,spec.1])
    intro index leftInside rightInside
    rw [List.getElem_map,List.getElem_ofFn]
    have inside : index<rows.length := by simpa only [List.length_map] using leftInside
    have within : index≤ell+1 := by have count := spec.1; omega
    ext n
    rw [SEAElkiesSpecializationMeaning.coefficient_getD,SEAStoredBivariate.mapped_getD,Polynomial.coeff_map]
    have cell := spec.2 index within n
    rw [List.getD_eq_getElem _ _ inside] at cell
    exact cell
  exact congrArg fromCoefficients same

theorem actual_bivariate_norm (hom : Int→+*R) (ell verification : Nat) [NeZero ell] (rows : List (List Int))
    (spec : SEAEtaNormalizedCore.Spec hom ell verification rows) :
    SEAElkiesPartialSemantics.polynomial hom (SEAElkiesPartialLayout.cells 0 rows)=
      SEAEtaBivariateNorm59.asBivariate (norm hom ell verification) := by
  rw [SEAStoredBivariate.actual_polynomial,nested_eq_norm hom ell verification rows spec]

theorem field_norm_fiber {F : Type*} [Field F] (ell verification : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (units : ∀ index : Nat,0 < index→index≤ell+1→(index : F)≠0) (j : F) :
    (norm (Int.castRingHom F) ell verification).map (Polynomial.evalRingHom j)=
      SEAEtaUniversalNewton59.fiber ell verification j := by
  classical
  have primitive : IsPrimitiveRoot (SEAEtaAnalyticTwists.rootUnit ell) ell := by
    apply IsPrimitiveRoot.coe_units_iff.mp
    simpa only [SEAEtaAnalyticTwists.root_unit_val] using SEAEtaAnalyticConjugates.root_primitive ell (NeZero.pos ell)
  have rowValue (index : Fin (ell+2)) :
      Polynomial.eval j ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification (ell+1-index.val)).map (Int.castRingHom F))=
        SEAEtaNewton.recover (fun i => SEAEtaUniversalNewton59.traceValue ell verification i j) (ell+1-index.val) := by
    rw [SEAEtaIntegerPolynomial59.row_polynomial_map (SEAEtaAnalyticTwists.rootUnit ell) ell verification
      primitive units (ell+1-index.val) (by omega),SEAEtaPolynomialNewtonLoop59.polynomial_recover_evaluation]
    simp only [SEAEtaPolynomialNewtonLoop59.source_trace_evaluation]
  unfold norm
  rw [map_from_coefficients,List.map_ofFn]
  simp only [Function.comp_def]
  have values : (fun index : Fin (ell+2) => (Polynomial.evalRingHom j)
      ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification (ell+1-index.val)).map (Int.castRingHom F)))=
      (fun index => SEAEtaNewton.recover (fun i => SEAEtaUniversalNewton59.traceValue ell verification i j) (ell+1-index.val)) := by
    funext index
    exact rowValue index
  rw [values,SEAEtaHostFiberBridge.from_coefficients_ofFn,Polynomial.ofFn_eq_sum_monomial]
  unfold SEAEtaUniversalNewton59.fiber SEAEtaNewton.assemble
  exact Fin.sum_univ_eq_sum_range (fun index : Nat => Polynomial.monomial index
    (SEAEtaNewton.recover (fun i => SEAEtaUniversalNewton59.traceValue ell verification i j) (ell+1-index))) (ell+2)

end Cryptopals.SEAStoredNorm
