import SEAElkiesFixedRootMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Literal low-first shapes of the actual normalized monic gcd array.
These bridge the source's length tests to the linear/quadratic formulas;
the integer leading one is derived from canonicality and field monicity. -/
namespace Cryptopals.SEAElkiesFixedArrayMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofFixedCanonicalArrays
open SEAElkiesFixedInput SEAElkiesFixedRootWork SEAElkiesFixedRootMeaning

theorem output_nonempty (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute csharp p ell input).value≠[] := by
  intro empty
  apply (output_monic csharp p ell input).ne_zero
  change fromCoefficients (castCoefficients p (compute csharp p ell input).value)=0
  rw [empty,castCoefficients,fromCoefficients_empty]

theorem output_degree_length (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (denote p (compute csharp p ell input).value).natDegree=(compute csharp p ell input).value.length-1 := by
  have actual := normalizeFieldArray_natDegree p (compute csharp p ell input).value
    (by rw [output_normalized]; exact output_nonempty csharp p ell input)
  rw [output_normalized] at actual
  exact actual

theorem output_top (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute csharp p ell input).value.getD ((compute csharp p ell input).value.length-1) 0=1 := by
  have field := (output_monic csharp p ell input).coeff_natDegree
  rw [output_degree_length] at field
  change (fromCoefficients (castCoefficients p (compute csharp p ell input).value)).coeff
    ((compute csharp p ell input).value.length-1)=1 at field
  rw [SEAElkiesSpecializationMeaning.coefficient_getD,SEAElkiesSpecializationMeaning.cast_getD] at field
  exact SEAEtaNewtonCanonical.canonical_value_eq p _ 1
    (SEAElkiesFixedAddWork.getD_canonical p (Fact.out : Nat.Prime p).pos _ (output_canonical csharp p ell input) _)
    ⟨by omega,by exact_mod_cast (Fact.out : Nat.Prime p).one_lt⟩ (by simpa only [Int.cast_one] using field)

theorem linear_shape (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell)
    (length : (compute csharp p ell input).value.length=2) :
    ∃ constant, (compute csharp p ell input).value=[constant,1] := by
  have top := output_top csharp p ell input
  generalize actual : (compute csharp p ell input).value=values at top length ⊢
  cases values with
  | nil => simp at length
  | cons constant tail =>
      cases tail with
      | nil => simp at length
      | cons lead rest =>
          have empty : rest=[] := List.length_eq_zero_iff.mp (by simp only [List.length_cons] at length; omega)
          subst rest
          have one : lead=1 := top
          exact ⟨constant,by rw [one]⟩

theorem quadratic_shape (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell)
    (length : (compute csharp p ell input).value.length=3) :
    ∃ constant linear, (compute csharp p ell input).value=[constant,linear,1] := by
  have top := output_top csharp p ell input
  generalize actual : (compute csharp p ell input).value=values at top length ⊢
  cases values with
  | nil => simp at length
  | cons constant tail =>
      cases tail with
      | nil => simp at length
      | cons linear tail =>
          cases tail with
          | nil => simp at length
          | cons lead rest =>
              have empty : rest=[] := List.length_eq_zero_iff.mp (by simp only [List.length_cons] at length; omega)
              subst rest
              have one : lead=1 := top
              exact ⟨constant,linear,by rw [one]⟩

end Cryptopals.SEAElkiesFixedArrayMeaning
