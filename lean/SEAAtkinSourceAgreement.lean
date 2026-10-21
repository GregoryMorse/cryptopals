import SEAAtkinFiberInput
import SEAAtkinFastReduction

set_option autoImplicit false

/-! The source-shaped long-division and cached Newton routes produce not
merely equal polynomials, but the same canonical low-first integer array.
This identifies C#'s single-reduction and Python's two-reduction Horner
paths at the observable coefficient boundary. -/
namespace Cryptopals.SEAAtkinSourceAgreement

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAAtkinIntegerCompose SEAAtkinFastReduction

theorem integer_reduce_canonical (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow values : List Int) :
    normalizeFieldArray p (integerReduce p modulusLow values) =
      integerReduce p modulusLow values := by
  simpa [integerReduce] using
    (sourceDivisionResult_remainder_canonical p modulusLow values
      1 1 (by simp))

theorem fast_reduce_canonical (p degree : Nat)
    (modulusValues values cache : List Int) :
    normalizeFieldArray p (fastReduce p degree modulusValues values cache) =
      fastReduce p degree modulusValues values cache := by
  by_cases short : values.length ≤ degree
  · simp [fastReduce, short, normalizeFieldArray_idempotent]
  · simp [fastReduce, short, SchoofNewtonOutput.cachedFastOutput,
      SchoofNewtonOutput.fastOutput, normalizeFieldArray_idempotent]

theorem integer_compose_canonical (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow value coefficients : List Int) :
    normalizeFieldArray p (integerCompose p modulusLow value coefficients) =
      integerCompose p modulusLow value coefficients := by
  cases coefficients with
  | nil => rfl
  | cons coefficient tail =>
      exact integer_reduce_canonical p modulusLow _

theorem fast_compose_canonical (p degree : Nat)
    (modulusValues cache value coefficients : List Int) :
    normalizeFieldArray p
      (fastCompose p degree modulusValues cache value coefficients) =
        fastCompose p degree modulusValues cache value coefficients := by
  cases coefficients with
  | nil => rfl
  | cons coefficient tail =>
      exact fast_reduce_canonical p degree modulusValues _ cache

theorem fast_compose_double_canonical (p degree : Nat)
    (modulusValues cache value coefficients : List Int) :
    normalizeFieldArray p
      (fastComposeDouble p degree modulusValues cache value coefficients) =
        fastComposeDouble p degree modulusValues cache value coefficients := by
  cases coefficients with
  | nil => rfl
  | cons coefficient tail =>
      exact fast_reduce_canonical p degree modulusValues _ cache

theorem integer_equals_fast_double (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow cache value coefficients : List Int)
    (cacheNonempty : 0 < cache.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ cache.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p cache)) :
    integerCompose p modulusLow value coefficients =
      fastComposeDouble p modulusLow.length (modulusLow ++ [1]) cache
        value coefficients := by
  let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
  obtain ⟨monic, degree, _⟩ :=
    SEAAtkinFiberInput.appended_unit_fiber p modulusLow
  have modulusLength : (modulusLow ++ [1]).length =
      fiber.natDegree + 1 := by
    simp only [List.length_append, List.length_singleton, fiber, degree]
  have integerPolynomial :=
    integer_compose_refines_reduced p modulusLow value coefficients
  have fastPolynomial :=
    fast_compose_double_refines_reduced p fiber (modulusLow ++ [1])
      cache value coefficients monic modulusLength rfl cacheNonempty
      cacheCorrect
  have polynomial :
      fromCoefficients (castCoefficients p
        (integerCompose p modulusLow value coefficients)) =
      fromCoefficients (castCoefficients p
        (fastComposeDouble p modulusLow.length (modulusLow ++ [1])
          cache value coefficients)) := by
    rw [degree] at fastPolynomial
    exact integerPolynomial.trans fastPolynomial.symm
  have canonical := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  rwa [integer_compose_canonical, fast_compose_double_canonical] at canonical

theorem integer_equals_fast_single (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow cache value coefficients : List Int)
    (cacheNonempty : 0 < cache.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ cache.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p cache)) :
    integerCompose p modulusLow value coefficients =
      fastCompose p modulusLow.length (modulusLow ++ [1]) cache
        value coefficients := by
  let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
  obtain ⟨monic, degree, _⟩ :=
    SEAAtkinFiberInput.appended_unit_fiber p modulusLow
  have modulusLength : (modulusLow ++ [1]).length =
      fiber.natDegree + 1 := by
    simp only [List.length_append, List.length_singleton, fiber, degree]
  have integerPolynomial :=
    integer_compose_refines_reduced p modulusLow value coefficients
  have fastPolynomial :=
    fast_compose_refines_reduced p fiber (modulusLow ++ [1])
      cache value coefficients monic modulusLength rfl cacheNonempty
      cacheCorrect
  have polynomial :
      fromCoefficients (castCoefficients p
        (integerCompose p modulusLow value coefficients)) =
      fromCoefficients (castCoefficients p
        (fastCompose p modulusLow.length (modulusLow ++ [1])
          cache value coefficients)) := by
    rw [degree] at fastPolynomial
    exact integerPolynomial.trans fastPolynomial.symm
  have canonical := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  rwa [integer_compose_canonical, fast_compose_canonical] at canonical

theorem fast_single_equals_double (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow cache value coefficients : List Int)
    (cacheNonempty : 0 < cache.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ cache.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p cache)) :
    fastCompose p modulusLow.length (modulusLow ++ [1]) cache
        value coefficients =
      fastComposeDouble p modulusLow.length (modulusLow ++ [1]) cache
        value coefficients := by
  exact (integer_equals_fast_single p modulusLow cache value coefficients
    cacheNonempty cacheCorrect).symm.trans
      (integer_equals_fast_double p modulusLow cache value coefficients
        cacheNonempty cacheCorrect)

end Cryptopals.SEAAtkinSourceAgreement
