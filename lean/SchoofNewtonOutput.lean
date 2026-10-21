import SchoofNewtonCache

/-! The final returned low-first integer array of the fast Schoof reducer.
    The quotient proof alone concerns a polynomial difference; this module
    proves the source-shaped low prefix and normalization denote the actual
    remainder. -/

namespace Cryptopals.SchoofNewtonOutput

open Polynomial
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofKaratsuba
open Cryptopals.SchoofNewtonListBridge
open Cryptopals.SchoofNewtonInteger
open Cryptopals.SchoofNewtonInverse
open Cryptopals.SchoofNewtonCache

def fastOutput (p degree : ℕ)
    (modulusValues values inverse : List ℤ) : List ℤ :=
  let reversedHigh := (values.rtake (values.length - degree)).reverse
  let reversedProduct := karatsuba reversedHigh inverse
  let reversedQuotient := paddedTake (values.length - degree) reversedProduct
  let quotient := reversedQuotient.reverse
  let product := karatsuba quotient modulusValues
  normalizeFieldArray p
    ((sourceIntegerDifference p values product).take degree)

/-- For a monic modulus, the returned normalized low array is the exact
    polynomial remainder, with no assumed high-cell runtime check. -/
theorem fastOutput_eq_remainder
    (p : ℕ) [Fact (Nat.Prime p)]
    (modulus : Polynomial (ZMod p))
    (modulusValues values inverse : List ℤ)
    (width : ℕ) (positive : 0 < width) (monic : modulus.Monic)
    (modulusDenotation :
      fromCoefficients (castCoefficients p modulusValues) = modulus)
    (sourceLength : values.length = modulus.natDegree + width)
    (inverseCorrect : X ^ width ∣
      1 - modulus.reflect modulus.natDegree *
        fromCoefficients (castCoefficients p inverse)) :
    fromCoefficients
        (castCoefficients p
          (fastOutput p modulus.natDegree modulusValues values inverse)) =
      fromCoefficients (castCoefficients p values) %ₘ modulus := by
  let reversedHigh := (values.rtake width).reverse
  let reversedProduct := karatsuba reversedHigh inverse
  let reversedQuotient := paddedTake width reversedProduct
  let quotient := reversedQuotient.reverse
  let product := karatsuba quotient modulusValues
  have differenceDenotation :
      fromCoefficients
        (castCoefficients p (sourceIntegerDifference p values product)) =
        fromCoefficients (castCoefficients p values) -
          modulus * fromCoefficients (castCoefficients p quotient) := by
    rw [sourceIntegerDifference_correct, cast_karatsuba_correct,
      modulusDenotation, _root_.mul_comm]
  have exact := integer_fast_reduction_eq_remainder
    p modulus values inverse width positive monic sourceLength inverseCorrect
  change fromCoefficients (castCoefficients p values) -
      modulus * fromCoefficients (castCoefficients p quotient) =
      fromCoefficients (castCoefficients p values) %ₘ modulus at exact
  have lowDegree :
      (fromCoefficients (castCoefficients p values) %ₘ modulus).degree <
        ((X : Polynomial (ZMod p)) ^ modulus.natDegree).degree := by
    simpa [degree_X_pow, degree_eq_natDegree monic.ne_zero] using
      (degree_modByMonic_lt
        (fromCoefficients (castCoefficients p values)) monic)
  have truncateRemainder :
      truncate modulus.natDegree
        (fromCoefficients (castCoefficients p values) %ₘ modulus) =
        fromCoefficients (castCoefficients p values) %ₘ modulus := by
    simpa [truncate] using
      (modByMonic_eq_self_iff
        (monic_X.pow modulus.natDegree)).mpr lowDegree
  have widthEq : values.length - modulus.natDegree = width := by omega
  unfold fastOutput
  rw [widthEq, normalizeFieldArray_polynomial,
    castCoefficients_take, take_eq_truncate]
  simp [reversedHigh, reversedProduct, reversedQuotient,
    quotient, product, differenceDenotation, exact,
    truncateRemainder]

/-- The normalized returned array remains correct when its reciprocal is
    served from a persistent cache of any previously certified width. -/
def cachedFastOutput (p degree : ℕ)
    (modulusValues values cache : List ℤ) : List ℤ :=
  fastOutput p degree modulusValues values
    (cachedReciprocal p modulusValues.reverse
      (values.length - degree) cache)

theorem cachedFastOutput_eq_remainder
    (p : ℕ) [Fact (Nat.Prime p)]
    (modulus : Polynomial (ZMod p))
    (modulusValues values cache : List ℤ)
    (width : ℕ) (positive : 0 < width) (monic : modulus.Monic)
    (modulusLength : modulusValues.length = modulus.natDegree + 1)
    (modulusDenotation :
      fromCoefficients (castCoefficients p modulusValues) = modulus)
    (sourceLength : values.length = modulus.natDegree + width)
    (cacheNonempty : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣
      1 - modulus.reflect modulus.natDegree *
        fromCoefficients (castCoefficients p cache)) :
    fromCoefficients (castCoefficients p
      (cachedFastOutput p modulus.natDegree
        modulusValues values cache)) =
      fromCoefficients (castCoefficients p values) %ₘ modulus := by
  have modulusNonempty : 0 < modulusValues.length := by omega
  have reversedDenotation :
      fromCoefficients (castCoefficients p modulusValues.reverse) =
        modulus.reflect modulus.natDegree := by
    rw [cast_reverse,
      reverse_eq_reflect (castCoefficients p modulusValues)
        (by rw [castCoefficients_length]; exact modulusNonempty),
      castCoefficients_length, modulusLength,
      Nat.add_sub_cancel_right, modulusDenotation]
  have inverseCorrect : X ^ width ∣
      1 - modulus.reflect modulus.natDegree *
        fromCoefficients (castCoefficients p
          (cachedReciprocal p modulusValues.reverse width cache)) := by
    rw [← reversedDenotation]
    apply cachedReciprocal_correct p modulusValues.reverse width cache
      cacheNonempty
    rw [reversedDenotation]
    exact cacheCorrect
  have widthEq : values.length - modulus.natDegree = width := by omega
  unfold cachedFastOutput
  rw [widthEq]
  exact fastOutput_eq_remainder p modulus modulusValues values
    (cachedReciprocal p modulusValues.reverse width cache)
    width positive monic modulusDenotation sourceLength inverseCorrect

end Cryptopals.SchoofNewtonOutput
