import SchoofDivisionFree
import SchoofSourceArrayEncoding
import SchoofRetryQueryBudget

/-! The manual leading-cell inverse and coefficient loop used by each
torsion-quotient constructor. Join generated coefficients to the exact
monic source encoding, rather than assuming a normalized modulus input. -/
namespace Cryptopals.SchoofModulusSource

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofSourceArrayEncoding
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofComponentInvariant

def normalizeModulus (p : Nat) (values : List Int) : Option (List Int) :=
  if empty : values = [] then none else do
    let inverse ← manualInverseInt p (values.getLast empty)
    some (normalizeIntegerCoefficients p values inverse)

private theorem trim_of_last_nonzero (values : List Int) (nonempty : values ≠ [])
    (lastNonzero : values.getLast nonempty ≠ 0) : trimIntegerHighZeros values = values := by
  induction values with
  | nil => contradiction
  | cons head tail ih =>
    cases tail with
    | nil => simpa [trimIntegerHighZeros] using lastNonzero
    | cons next rest =>
      have tailNonempty : next :: rest ≠ [] := by simp
      have tailLast : (next :: rest).getLast tailNonempty ≠ 0 := lastNonzero
      have unchanged := ih tailNonempty tailLast
      change (if head = 0 ∧ trimIntegerHighZeros (next :: rest) = [] then []
        else head :: trimIntegerHighZeros (next :: rest)) = head :: next :: rest
      rw [unchanged]
      simp

theorem scaled_polynomial_is_normalize (p : Nat) [Fact (Nat.Prime p)] (values : List Int)
    (nonempty : values ≠ []) (inverse : Int)
    (inverseLaw : (values.getLast nonempty : ZMod p) * (inverse : ZMod p) = 1) :
    poly p (normalizeIntegerCoefficients p values inverse) = normalize (poly p values) := by
  have decomposition : values.dropLast ++ [values.getLast nonempty] = values :=
    List.dropLast_append_getLast nonempty
  have monic := normalized_modulus_is_monic p values.dropLast (values.getLast nonempty) inverse inverseLaw
  rw [decomposition] at monic
  have inverseNonzero : (inverse : ZMod p) ≠ 0 := by
    intro zero
    simp only [zero, mul_zero, zero_ne_one] at inverseLaw
  have unit : IsUnit (C (inverse : ZMod p) : Polynomial (ZMod p)) :=
    Polynomial.isUnit_C.mpr (isUnit_iff_ne_zero.mpr inverseNonzero)
  obtain ⟨scalar, scalarEq⟩ := unit
  have related : Associated (poly p values) (poly p (normalizeIntegerCoefficients p values inverse)) :=
    ⟨scalar, by rw [scalarEq]; exact (normalized_polynomial_is_scaled p values inverse).symm⟩
  have normalized := normalize_eq_normalize_iff_associated.mpr related
  rw [monic.normalize_eq_self] at normalized
  exact normalized.symm

theorem scaled_coefficients_canonical (p : Nat) [Fact (Nat.Prime p)] (values : List Int)
    (nonempty : values ≠ []) (inverse : Int)
    (inverseLaw : (values.getLast nonempty : ZMod p) * (inverse : ZMod p) = 1) :
    normalizeFieldArray p (normalizeIntegerCoefficients p values inverse) =
      normalizeIntegerCoefficients p values inverse := by
  let output := normalizeIntegerCoefficients p values inverse
  have length : output.length = values.length := by simp [output, normalizeIntegerCoefficients]
  have outputNonempty : output ≠ [] := by
    intro empty
    have positive := List.length_pos_of_ne_nil nonempty
    simp only [empty, List.length_nil] at length
    omega
  have top : output.getLast outputNonempty = (values.getLast nonempty * inverse) % (p : Int) := by
    simp [output, normalizeIntegerCoefficients]
  have topField : (output.getLast outputNonempty : ZMod p) = 1 := by
    rw [top, cast_mod, Int.cast_mul]
    exact inverseLaw
  have topNonzero : output.getLast outputNonempty ≠ 0 := by
    intro zero
    simp only [zero, Int.cast_zero, zero_ne_one] at topField
  have trimmed : trimIntegerHighZeros output = output := trim_of_last_nonzero output outputNonempty topNonzero
  have reduced : ∀ value ∈ output, value % (p : Int) = value := by
    intro value member
    obtain ⟨coefficient, _, rfl⟩ := List.mem_map.mp member
    simp
  change normalizeFieldArray p output = output
  have mapped : reduceIntegerCoefficients p output = output := by
    change output.map (fun value => value % (p : Int)) = output
    calc
      _ = output.map id := List.map_congr_left (fun value member => reduced value member)
      _ = output := List.map_id output
  rw [normalizeFieldArray, mapped, trimmed]

theorem constructor_correct (p : Nat) [Fact (Nat.Prime p)] (values : List Int)
    (nonempty : values ≠ []) (topNonzero : (values.getLast nonempty : ZMod p) ≠ 0) :
    ∃ output, normalizeModulus p values = some output ∧
      poly p output = normalize (poly p values) ∧
      normalizeFieldArray p output = output ∧ output.length = values.length := by
  obtain ⟨inverse, found, law⟩ := manualInverseInt_correct p (values.getLast nonempty) topNonzero
  refine ⟨normalizeIntegerCoefficients p values inverse, ?_, ?_, ?_, ?_⟩
  · simp [normalizeModulus, nonempty, found]
  · exact scaled_polynomial_is_normalize p values nonempty inverse law
  · exact scaled_coefficients_canonical p values nonempty inverse law
  · simp [normalizeIntegerCoefficients]

theorem constructor_encoding (p : Nat) [Fact (Nat.Prime p)] (values : List Int)
    (nonempty : values ≠ []) (topNonzero : (values.getLast nonempty : ZMod p) ≠ 0)
    (output : List Int) (returned : normalizeModulus p values = some output) :
    output = initial p (normalize (poly p values)) ++ [1] := by
  obtain ⟨actual, observed, meaning, canonical, _⟩ := constructor_correct p values nonempty topNonzero
  have same : actual = output := Option.some.inj (observed.symm.trans returned)
  subst actual
  have rawNonzero : poly p values ≠ 0 := by
    intro zero
    have decomposition : values.dropLast ++ [values.getLast nonempty] = values := List.dropLast_append_getLast nonempty
    have top := congrArg (fun value : Polynomial (ZMod p) => value.coeff values.dropLast.length) zero
    rw [← decomposition] at top
    simp [poly, castCoefficients_append, castCoefficients, fromCoefficients_coeff_in_range,
      castCoefficients_length] at top
    exact topNonzero top
  have monic : (normalize (poly p values)).Monic := Polynomial.monic_normalize rawNonzero
  have reference := monic_parent_meaning p (normalize (poly p values)) monic
  have equal := normalizeFieldArray_eq_of_polynomial_eq p output
    (initial p (normalize (poly p values)) ++ [1]) (meaning.trans reference.symm)
  rwa [canonical, monic_parent_canonical] at equal

noncomputable def divisionModulus (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) :
    Option (List Int) := do
  let values ← SchoofDivisionSource.divisionPolynomial p a b ell
  normalizeModulus p values

def divisionModulusFree (p : Nat) (a b : Int) (ell : Nat) : Option (List Int) := do
  let values ← SchoofDivisionFree.divisionPolynomial p a b ell
  normalizeModulus p values

theorem division_modulus_correct (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (largeField : 3 < p) (largeIndex : 2 < ell) (odd : ell % 2 = 1)
    (primeToField : (ell : ZMod p) ≠ 0) :
    let original := (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)
    divisionModulus p a b ell = some (initial p (normalize original) ++ [1]) := by
  obtain ⟨values, returned, meaning⟩ :=
    SchoofDivisionSource.divisionPolynomial_correct p a b ell largeField (by omega) odd
  have canonical := SchoofDivisionCanonical.divisionPolynomial_canonical p largeField a b ell (by omega) odd values returned
  obtain ⟨_, long, top⟩ := SchoofDivisionSource.divisionPolynomial_degree_guards p a b ell
    largeField largeIndex odd primeToField values returned
  rw [canonical] at long top
  have nonempty : values ≠ [] := by intro empty; simp [empty] at long
  obtain ⟨output, observed, _, _, _⟩ := constructor_correct p values nonempty (top nonempty)
  have encoded := constructor_encoding p values nonempty (top nonempty) output observed
  change poly p values = (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int) at meaning
  rw [meaning] at encoded
  simp only [divisionModulus, returned]
  change normalizeModulus p values = _
  rw [observed, encoded]

theorem division_modulus_valid (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (largeField : 3 < p) (largeIndex : 2 < ell) (odd : ell % 2 = 1)
    (primeToField : (ell : ZMod p) ≠ 0) (output : List Int)
    (returned : divisionModulus p a b ell = some output) :
    let original := (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)
    Valid original (cubic (a : ZMod p) (b : ZMod p)) ⟨poly p output, none⟩ := by
  let original := (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)
  have degree := SchoofOddDegree.odd_classical_degree p a b ell (Nat.odd_iff.mpr odd) primeToField
  have positive : 0 < original.natDegree := by
    rw [degree]
    have square : 9 ≤ ell ^ 2 := by nlinarith
    omega
  have nonzero : original ≠ 0 := by intro zero; simp only [zero, Polynomial.natDegree_zero, lt_self_iff_false] at positive
  have observed := division_modulus_correct p a b ell largeField largeIndex odd primeToField
  have encoded : output = initial p (normalize original) ++ [1] := Option.some.inj (returned.symm.trans observed)
  rw [encoded, monic_parent_meaning p _ (Polynomial.monic_normalize nonzero)]
  exact SchoofRetryQueryBudget.normalized_initial_valid original (cubic (a : ZMod p) (b : ZMod p)) positive

theorem division_modulus_eq_free (p : Nat) [Fact (Nat.Prime p)] (largeField : 3 < p) (a b : Int) (ell : Nat) :
    divisionModulus p a b ell = divisionModulusFree p a b ell := by
  unfold divisionModulus divisionModulusFree
  rw [SchoofDivisionFree.divisionPolynomial_eq_tagged p largeField a b ell]

end Cryptopals.SchoofModulusSource
