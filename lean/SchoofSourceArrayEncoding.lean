import SchoofPreparedHost

/-! Canonical source arrays for every monic runtime component. Internal
zeros before the leading coefficient are retained: trimming the low part
alone would incorrectly change a modulus such as X^d. -/
namespace Cryptopals.SchoofSourceArrayEncoding

open Polynomial
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofSourceSplitSelection

def coefficients (p : Nat) (value : Polynomial (ZMod p)) (length : Nat) : List Int :=
  (List.range length).map (fun index => ((value.coeff index).val : Int))

theorem coefficients_meaning (p : Nat) [Fact (Nat.Prime p)] (value : Polynomial (ZMod p)) :
    poly p (coefficients p value (value.natDegree + 1)) = value := by
  ext index
  by_cases within : index < value.natDegree + 1
  · rw [Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range _ index
      (by simp only [castCoefficients_length, coefficients, List.length_map, List.length_range]; exact within)]
    rw [castCoefficients_get p _ index
      (by simp only [coefficients, List.length_map, List.length_range]; exact within)]
    simp only [coefficients, List.get_eq_getElem, List.getElem_map, List.getElem_range,
      Int.cast_natCast, ZMod.natCast_zmod_val]
  · rw [Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_outside _ index
      (by simp [castCoefficients_length, coefficients]; omega)]
    exact (Polynomial.coeff_eq_zero_of_natDegree_lt (by omega)).symm

theorem coefficients_reduced (p : Nat) [Fact (Nat.Prime p)]
    (value : Polynomial (ZMod p)) (length : Nat) :
    ∀ cell ∈ coefficients p value length, cell % (p : Int) = cell := by
  intro cell member
  obtain ⟨index, _, rfl⟩ := List.mem_map.mp member
  exact Int.emod_eq_of_lt (Int.natCast_nonneg _) (by exact_mod_cast ZMod.val_lt (value.coeff index))

theorem trim_append_one (values : List Int) : trimIntegerHighZeros (values ++ [1]) = values ++ [1] := by
  induction values with
  | nil => simp [trimIntegerHighZeros]
  | cons head tail ih => simp [trimIntegerHighZeros, ih]

def initial (p : Nat) (value : Polynomial (ZMod p)) : List Int :=
  coefficients p value value.natDegree

theorem monic_parent_meaning (p : Nat) [Fact (Nat.Prime p)]
    (value : Polynomial (ZMod p)) (monic : value.Monic) :
    poly p (initial p value ++ [1]) = value := by
  have meaning := coefficients_meaning p value
  haveI : Fact (1 < p) := ⟨(Fact.out : Nat.Prime p).one_lt⟩
  have oneVal : (1 : ZMod p).val = 1 := ZMod.val_one p
  simpa only [coefficients, List.range_succ, List.map_append, List.map_singleton,
    monic.coeff_natDegree, oneVal, Int.ofNat_one, initial] using meaning

theorem monic_parent_canonical (p : Nat) [Fact (Nat.Prime p)]
    (value : Polynomial (ZMod p)) :
    normalizeFieldArray p (initial p value ++ [1]) = initial p value ++ [1] := by
  have oneReduced : (1 : Int) % (p : Int) = 1 := by
    apply Int.emod_eq_of_lt (by omega)
    exact_mod_cast (Fact.out : Nat.Prime p).one_lt
  have reduced : ∀ cell ∈ initial p value ++ [1], cell % (p : Int) = cell := by
    intro cell member
    rcases List.mem_append.mp member with low | high
    · exact coefficients_reduced p value value.natDegree cell low
    · simpa only [List.mem_singleton.mp high] using oneReduced
  simpa only [trim_append_one] using normalizeFieldArray_trim_of_reduced p _ reduced

theorem initial_length (p : Nat) (value : Polynomial (ZMod p)) :
    (initial p value).length = value.natDegree := by simp [initial, coefficients]

end Cryptopals.SchoofSourceArrayEncoding
