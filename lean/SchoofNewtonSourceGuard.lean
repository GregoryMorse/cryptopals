import SchoofReducerDispatch

/-! The source's integer coefficient cancellation guard follows from the
cached Newton quotient itself. Missing product cells have value zero, as
in the C# loop; Python's direct indexing also requires its convolution
length invariant. This module does not assume that the guard passed. -/
namespace Cryptopals.SchoofNewtonSourceGuard

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofKaratsuba
open Cryptopals.SchoofNewtonListBridge
open Cryptopals.SchoofNewtonCache

def cell (values : List Int) (index : Nat) : Int := (values[index]?).getD 0

theorem coefficient_cell (p : Nat) (values : List Int) (index : Nat) :
    (poly p values).coeff index = (cell values index : ZMod p) := by
  by_cases inside : index < values.length
  · rw [fromCoefficients_coeff_in_range _ index (by rw [castCoefficients_length]; exact inside),
      castCoefficients_get p values index inside]
    simp [cell, List.get_eq_getElem, inside]
  · rw [fromCoefficients_coeff_outside _ index (by rw [castCoefficients_length]; omega)]
    simp [cell, List.getElem?_eq_none (by omega : values.length ≤ index)]

def sourceQuotient (p : Nat) (initial values cache : List Int) : List Int :=
  let width := values.length - initial.length
  let inverse := cachedReciprocal p (initial ++ [1]).reverse width cache
  (paddedTake width (karatsuba (values.rtake width).reverse inverse)).reverse

def sourceProduct (p : Nat) (initial values cache : List Int) : List Int :=
  karatsuba (sourceQuotient p initial values cache) (initial ++ [1])

def highGuard (p degree : Nat) (values product : List Int) : Bool :=
  (List.range (values.length - degree)).all fun offset =>
    decide ((cell values (degree + offset) - cell product (degree + offset)) % (p : Int) = 0)

theorem source_quotient_remainder (p : Nat) [Fact (Nat.Prime p)]
    (initial values cache : List Int) (long : initial.length < values.length)
    (cachePositive : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣ 1 - (poly p (initial ++ [1])).reflect initial.length * poly p cache) :
    poly p values - poly p (initial ++ [1]) * poly p (sourceQuotient p initial values cache) =
      poly p values %ₘ poly p (initial ++ [1]) := by
  have degree := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
  have degreeEq : (poly p (initial ++ [1])).natDegree = initial.length := by
    simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using degree.natDegree_eq
  have monic : (poly p (initial ++ [1])).Monic := by
    simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using degree.monic
  have exactRemainder := cached_integer_fast_reduction_eq_remainder p (poly p (initial ++ [1]))
    (initial ++ [1]) values cache (values.length - initial.length) (by omega) monic
    (by simp [degreeEq]) rfl (by rw [degreeEq]; omega) cachePositive (by
      rw [degreeEq]
      exact cacheCorrect)
  simpa only [sourceQuotient, poly] using exactRemainder

theorem high_cell_cancels (p : Nat) [Fact (Nat.Prime p)]
    (initial values cache : List Int) (positive : 0 < initial.length)
    (long : initial.length < values.length) (cachePositive : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣ 1 - (poly p (initial ++ [1])).reflect initial.length * poly p cache)
    (index : Nat) (high : initial.length ≤ index) :
    (cell values index - cell (sourceProduct p initial values cache) index) % (p : Int) = 0 := by
  have degree := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
  have degreeEq : (poly p (initial ++ [1])).natDegree = initial.length := by
    simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using degree.natDegree_eq
  have monic : (poly p (initial ++ [1])).Monic := by
    simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using degree.monic
  have notOne : poly p (initial ++ [1]) ≠ 1 := by
    intro one
    rw [one, Polynomial.natDegree_one] at degreeEq
    omega
  have remainderBound := Polynomial.natDegree_modByMonic_lt (poly p values) monic notOne
  have remainderZero : (poly p values %ₘ poly p (initial ++ [1])).coeff index = 0 := by
    apply Polynomial.coeff_eq_zero_of_natDegree_lt
    apply remainderBound.trans_le
    rwa [degreeEq]
  have productMeaning : poly p (sourceProduct p initial values cache) =
      poly p (initial ++ [1]) * poly p (sourceQuotient p initial values cache) := by
    dsimp only [sourceProduct, poly]
    rw [cast_karatsuba_correct, _root_.mul_comm]
  have checked : (poly p values - poly p (sourceProduct p initial values cache)).coeff index = 0 := by
    rw [productMeaning, source_quotient_remainder p initial values cache long cachePositive cacheCorrect]
    exact remainderZero
  rw [Polynomial.coeff_sub, coefficient_cell, coefficient_cell] at checked
  have castZero : ((cell values index - cell (sourceProduct p initial values cache) index : Int) : ZMod p) = 0 := by
    rw [Int.cast_sub]
    exact checked
  have residues := (ZMod.intCast_eq_intCast_iff'
    (cell values index - cell (sourceProduct p initial values cache) index) 0 p).mp
    (by simpa only [Int.cast_zero] using castZero)
  simpa only [Int.zero_emod] using residues

theorem high_guard_accepts (p : Nat) [Fact (Nat.Prime p)]
    (initial values cache : List Int) (positive : 0 < initial.length)
    (long : initial.length < values.length) (cachePositive : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣ 1 - (poly p (initial ++ [1])).reflect initial.length * poly p cache) :
    highGuard p initial.length values (sourceProduct p initial values cache) = true := by
  apply List.all_eq_true.mpr
  intro offset _
  simpa only [decide_eq_true_eq] using high_cell_cancels p initial values cache
    positive long cachePositive cacheCorrect (initial.length + offset) (by omega)

end Cryptopals.SchoofNewtonSourceGuard
