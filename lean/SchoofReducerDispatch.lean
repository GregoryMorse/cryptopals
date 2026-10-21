import SchoofPreparedHost
import SchoofNewtonOutput
import SchoofFastReduction

/-! The hosts' degree-96 dispatch, input normalization, short-input return,
and cached Newton output. Literal canonical arrays, not just evaluations,
agree with the manual reference reducer for every certified cache state. -/
namespace Cryptopals.SchoofReducerDispatch

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofPreparedHost
open Cryptopals.SchoofNewtonOutput

def input (backend : Backend) (p : Nat) (values : List Int) : List Int :=
  match backend with
  | .python => reduceIntegerCoefficients p values
  | .csharp => normalizeFieldArray p values

theorem input_polynomial (backend : Backend) (p : Nat) (values : List Int) :
    poly p (input backend p values) = poly p values := by
  cases backend with
  | python => exact congrArg fromCoefficients (cast_reduceIntegerCoefficients p values)
  | csharp => exact normalizeFieldArray_polynomial p values

def dispatch (backend : Backend) (p : Nat) (initial cache values : List Int) : List Int :=
  if 96 ≤ initial.length then
    let source := input backend p values
    if source.length ≤ initial.length then normalizeFieldArray p source
    else cachedFastOutput p initial.length (initial ++ [1]) source cache
  else reducer backend p initial values

theorem dispatch_canonical (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (initial cache values : List Int) :
    normalizeFieldArray p (dispatch backend p initial cache values) = dispatch backend p initial cache values := by
  unfold dispatch
  split
  · dsimp only
    split
    · exact normalizeFieldArray_idempotent p _
    · exact normalizeFieldArray_idempotent p _
  · exact (reducer_valid backend p initial values).1

theorem dispatch_polynomial (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (initial cache values : List Int) (cachePositive : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣ 1 - (poly p (initial ++ [1])).reflect initial.length * poly p cache) :
    poly p (dispatch backend p initial cache values) = poly p values %ₘ poly p (initial ++ [1]) := by
  have degree := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
  have degreeEq : (poly p (initial ++ [1])).natDegree = initial.length := by
    simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using degree.natDegree_eq
  have monic : (poly p (initial ++ [1])).Monic := by
    simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using degree.monic
  unfold dispatch
  split
  · dsimp only
    split
    next short =>
      have normalized : poly p (normalizeFieldArray p (input backend p values)) =
          poly p (input backend p values) := normalizeFieldArray_polynomial p _
      rw [normalized]
      have exactRemainder := SchoofFastReduction.remainder_of_high_cells
        (poly p (initial ++ [1])) (poly p (input backend p values)) 0 monic (by
          intro index high
          simp only [mul_zero, sub_zero]
          exact fromCoefficients_coeff_outside _ index (by
            rw [castCoefficients_length]
            omega))
      simpa only [mul_zero, sub_zero, input_polynomial] using exactRemainder
    next long =>
      have widthPositive : 0 < (input backend p values).length - initial.length := by omega
      have exactRemainder := cachedFastOutput_eq_remainder p (poly p (initial ++ [1]))
        (initial ++ [1]) (input backend p values) cache
        ((input backend p values).length - initial.length) widthPositive monic
        (by simp [degreeEq]) rfl (by rw [degreeEq]; omega) cachePositive (by
          rw [degreeEq]
          exact cacheCorrect)
      rw [degreeEq] at exactRemainder
      simpa only [input_polynomial] using exactRemainder
  · exact reducer_polynomial backend p initial values

/-- Cache width and input trimming may differ between the hosts; after a
certified Newton reduction their canonical returned arrays are identical
to each host's already verified manual route. -/
theorem dispatch_eq_manual (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (initial cache values : List Int) (cachePositive : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣ 1 - (poly p (initial ++ [1])).reflect initial.length * poly p cache) :
    dispatch backend p initial cache values = reducer backend p initial values := by
  have polynomial : poly p (dispatch backend p initial cache values) = poly p (reducer backend p initial values) := by
    rw [dispatch_polynomial backend p initial cache values cachePositive cacheCorrect, reducer_polynomial]
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  rwa [dispatch_canonical, (reducer_valid backend p initial values).1] at arrays

theorem dispatch_function_eq (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (initial cache : List Int) (cachePositive : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣ 1 - (poly p (initial ++ [1])).reflect initial.length * poly p cache) :
    dispatch backend p initial cache = reducer backend p initial := by
  funext values
  exact dispatch_eq_manual backend p initial cache values cachePositive cacheCorrect

theorem dispatch_preparation_eq (backend : Backend) (p characteristic : Nat) [Fact (Nat.Prime p)]
    (initial cache baseCurve : List Int) (rawRoot : Option (List Int))
    (cachePositive : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣ 1 - (poly p (initial ++ [1])).reflect initial.length * poly p cache) :
    SchoofFrobeniusPreparation.prepare p characteristic (dispatch backend p initial cache) baseCurve rawRoot =
      SchoofFrobeniusPreparation.prepare p characteristic (reducer backend p initial) baseCurve rawRoot := by
  rw [dispatch_function_eq backend p initial cache cachePositive cacheCorrect]

theorem dispatch_arithmetic_eq (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (initial cache baseCurve : List Int) (zeroTest : SchoofIntegerZeroTest.Coordinate → Option Bool)
    (cachePositive : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣ 1 - (poly p (initial ++ [1])).reflect initial.length * poly p cache) :
    SchoofIntegerOperations.integerOps p (dispatch backend p initial cache)
        (dispatch backend p initial cache baseCurve) zeroTest =
      SchoofIntegerOperations.integerOps p (reducer backend p initial)
        (reducer backend p initial baseCurve) zeroTest := by
  rw [dispatch_function_eq backend p initial cache cachePositive cacheCorrect]

theorem initial_cache_correct (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) :
    X ^ ([1] : List Int).length ∣
      1 - (poly p (initial ++ [1])).reflect initial.length * poly p [1] := by
  have degree := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
  have degreeEq : (poly p (initial ++ [1])).natDegree = initial.length := by
    simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using degree.natDegree_eq
  have monic : (poly p (initial ++ [1])).Monic := by
    simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using degree.monic
  have one : poly p [1] = 1 := by
    simp [poly, castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
  rw [List.length_singleton, one]
  apply SchoofNewtonInverse.initial_precision
  rw [Polynomial.coeff_reflect, Polynomial.revAt_zero, ← degreeEq]
  exact monic.coeff_natDegree

end Cryptopals.SchoofReducerDispatch
