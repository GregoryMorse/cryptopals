import SEAAtkinIntegerCompose
import SchoofNewtonOutput

set_option autoImplicit false

/-! The Atkin host imports Schoof's polynomial quotient class. Its fast
reduction branch uses a cached Newton reciprocal; short inputs are simply
normalized. Both branches denote the same monic remainder. -/
namespace Cryptopals.SEAAtkinFastReduction

open Polynomial
open SchoofTorsionRing SchoofIntBridge SchoofNewtonOutput
open SchoofNewtonInteger

def fastReduce (p degree : Nat) (modulusValues values cache : List Int) :
    List Int :=
  if values.length ≤ degree then normalizeFieldArray p values
  else cachedFastOutput p degree modulusValues values cache

theorem singleton_cache_correct (p : Nat) [Fact (Nat.Prime p)]
    (fiber : (ZMod p)[X]) (monic : fiber.Monic) :
    X ^ ([1] : List Int).length ∣
      1 - fiber.reflect fiber.natDegree *
        fromCoefficients (castCoefficients p ([1] : List Int)) := by
  have constantOne : (fiber.reflect fiber.natDegree).coeff 0 = 1 := by
    rw [coeff_reflect, revAt_zero]
    change fiber.leadingCoeff = 1 at monic
    simpa only [leadingCoeff] using monic
  simpa [castCoefficients, fromCoefficients_cons,
    fromCoefficients_empty] using
    (SchoofNewtonInverse.initial_precision
      (fiber.reflect fiber.natDegree) constantOne)

theorem arbitrary_cache_requests_correct (p : Nat)
    [Fact (Nat.Prime p)] (fiber : (ZMod p)[X])
    (modulusValues : List Int) (requests : List Nat)
    (monic : fiber.Monic)
    (modulusLength : modulusValues.length = fiber.natDegree + 1)
    (modulusDenotation :
      fromCoefficients (castCoefficients p modulusValues) = fiber) :
    let cache := SchoofNewtonCache.growCacheMany p
      modulusValues.reverse requests [1]
    0 < cache.length ∧
      X ^ cache.length ∣ 1 - fiber.reflect fiber.natDegree *
        fromCoefficients (castCoefficients p cache) := by
  have modulusNonempty : 0 < modulusValues.length := by omega
  have reversedDenotation :
      fromCoefficients (castCoefficients p modulusValues.reverse) =
        fiber.reflect fiber.natDegree := by
    rw [cast_reverse,
      SchoofNewtonListBridge.reverse_eq_reflect
        (castCoefficients p modulusValues)
        (by rw [castCoefficients_length]; exact modulusNonempty),
      castCoefficients_length, modulusLength,
      Nat.add_sub_cancel_right, modulusDenotation]
  have initial := singleton_cache_correct p fiber monic
  rw [← reversedDenotation] at initial
  have result := SchoofNewtonCache.growCacheMany_correct p
    modulusValues.reverse requests [1] (by decide) initial
  simpa only [reversedDenotation] using result

theorem fast_reduce_correct (p : Nat) [Fact (Nat.Prime p)]
    (fiber : (ZMod p)[X])
    (modulusValues values cache : List Int)
    (monic : fiber.Monic)
    (modulusLength : modulusValues.length = fiber.natDegree + 1)
    (modulusDenotation :
      fromCoefficients (castCoefficients p modulusValues) = fiber)
    (cacheNonempty : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣
      1 - fiber.reflect fiber.natDegree *
        fromCoefficients (castCoefficients p cache)) :
    fromCoefficients
      (castCoefficients p
        (fastReduce p fiber.natDegree modulusValues values cache)) =
      fromCoefficients (castCoefficients p values) %ₘ fiber := by
  by_cases short : values.length ≤ fiber.natDegree
  · simp only [fastReduce, ite_eq_left short]
    rw [normalizeFieldArray_polynomial]
    symm
    apply (modByMonic_eq_self_iff monic).2
    rw [degree_eq_natDegree monic.ne_zero]
    apply (degree_lt_iff_coeff_zero _ _).2
    intro index above
    exact fromCoefficients_coeff_outside (castCoefficients p values)
      index (by rw [castCoefficients_length]; omega)
  · have positive : 0 < values.length - fiber.natDegree := by omega
    have sourceLength :
        values.length = fiber.natDegree +
          (values.length - fiber.natDegree) := by omega
    simp only [fastReduce, ite_eq_right short]
    exact cachedFastOutput_eq_remainder p fiber modulusValues values cache
      (values.length - fiber.natDegree) positive monic modulusLength
      modulusDenotation sourceLength cacheNonempty cacheCorrect

def fastCompose (p degree : Nat)
    (modulusValues cache value : List Int) : List Int → List Int
  | [] => []
  | coefficient :: tail =>
      fastReduce p degree modulusValues
        (sourceIntegerAdd p
          (SchoofKaratsuba.karatsuba
            (fastCompose p degree modulusValues cache value tail) value)
          [coefficient]) cache

theorem fast_compose_eq_reverse_foldl (p degree : Nat)
    (modulusValues cache value coefficients : List Int) :
    fastCompose p degree modulusValues cache value coefficients =
      coefficients.reverse.foldl
        (fun accumulator coefficient =>
          fastReduce p degree modulusValues
            (sourceIntegerAdd p
              (SchoofKaratsuba.karatsuba accumulator value)
              [coefficient]) cache) [] := by
  induction coefficients with
  | nil => rfl
  | cons coefficient tail ih =>
      simp only [fastCompose, List.reverse_cons, List.foldl_append,
        List.foldl_cons, List.foldl_nil]
      rw [ih]

theorem fast_compose_refines_reduced (p : Nat) [Fact (Nat.Prime p)]
    (fiber : (ZMod p)[X])
    (modulusValues cache value coefficients : List Int)
    (monic : fiber.Monic)
    (modulusLength : modulusValues.length = fiber.natDegree + 1)
    (modulusDenotation :
      fromCoefficients (castCoefficients p modulusValues) = fiber)
    (cacheNonempty : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣
      1 - fiber.reflect fiber.natDegree *
        fromCoefficients (castCoefficients p cache)) :
    fromCoefficients (castCoefficients p
      (fastCompose p fiber.natDegree modulusValues cache value coefficients)) =
        SEAAtkinComposition.composeReduced fiber
          (fromCoefficients (castCoefficients p value))
          (castCoefficients p coefficients) := by
  induction coefficients with
  | nil => simp [fastCompose, SEAAtkinComposition.composeReduced,
      castCoefficients, fromCoefficients_empty]
  | cons coefficient tail ih =>
      simp only [fastCompose, castCoefficients]
      rw [fast_reduce_correct p fiber modulusValues _ cache monic
        modulusLength modulusDenotation cacheNonempty cacheCorrect,
        sourceIntegerAdd_correct,
        SchoofKaratsuba.cast_karatsuba_correct, ih]
      simp [SEAAtkinComposition.composeReduced, castCoefficients,
        fromCoefficients_cons, fromCoefficients_empty]

theorem fast_compose_at_root (p : Nat) [Fact (Nat.Prime p)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X])
    (modulusValues cache value coefficients : List Int) (root : K)
    (monic : fiber.Monic)
    (modulusLength : modulusValues.length = fiber.natDegree + 1)
    (modulusDenotation :
      fromCoefficients (castCoefficients p modulusValues) = fiber)
    (cacheNonempty : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣
      1 - fiber.reflect fiber.natDegree *
        fromCoefficients (castCoefficients p cache))
    (rootOfFiber : aeval root fiber = 0) :
    aeval root (fromCoefficients (castCoefficients p
      (fastCompose p fiber.natDegree modulusValues cache value coefficients))) =
      aeval (aeval root (fromCoefficients (castCoefficients p value)))
        (fromCoefficients (castCoefficients p coefficients)) := by
  rw [fast_compose_refines_reduced p fiber modulusValues cache value
    coefficients monic modulusLength modulusDenotation cacheNonempty
    cacheCorrect,
    SEAAtkinComposition.compose_reduced_at_root fiber
      (fromCoefficients (castCoefficients p value))
      (castCoefficients p coefficients) root rootOfFiber,
    SEAAtkinHostList.from_coefficients_eq_schoof]

/-- Python's fast quotient API reduces the multiplication and then the
subsequent addition separately. -/
def fastComposeDouble (p degree : Nat)
    (modulusValues cache value : List Int) : List Int → List Int
  | [] => []
  | coefficient :: tail =>
      fastReduce p degree modulusValues
        (sourceIntegerAdd p
          (fastReduce p degree modulusValues
            (SchoofKaratsuba.karatsuba
              (fastComposeDouble p degree modulusValues cache value tail) value)
            cache)
          [coefficient]) cache

theorem fast_compose_double_eq_reverse_foldl (p degree : Nat)
    (modulusValues cache value coefficients : List Int) :
    fastComposeDouble p degree modulusValues cache value coefficients =
      coefficients.reverse.foldl
        (fun accumulator coefficient =>
          fastReduce p degree modulusValues
            (sourceIntegerAdd p
              (fastReduce p degree modulusValues
                (SchoofKaratsuba.karatsuba accumulator value) cache)
              [coefficient]) cache) [] := by
  induction coefficients with
  | nil => rfl
  | cons coefficient tail ih =>
      simp only [fastComposeDouble, List.reverse_cons, List.foldl_append,
        List.foldl_cons, List.foldl_nil]
      rw [ih]

theorem fast_compose_double_refines_reduced (p : Nat)
    [Fact (Nat.Prime p)] (fiber : (ZMod p)[X])
    (modulusValues cache value coefficients : List Int)
    (monic : fiber.Monic)
    (modulusLength : modulusValues.length = fiber.natDegree + 1)
    (modulusDenotation :
      fromCoefficients (castCoefficients p modulusValues) = fiber)
    (cacheNonempty : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣
      1 - fiber.reflect fiber.natDegree *
        fromCoefficients (castCoefficients p cache)) :
    fromCoefficients (castCoefficients p
      (fastComposeDouble p fiber.natDegree modulusValues cache value
        coefficients)) =
        SEAAtkinComposition.composeReduced fiber
          (fromCoefficients (castCoefficients p value))
          (castCoefficients p coefficients) := by
  induction coefficients with
  | nil => simp [fastComposeDouble, SEAAtkinComposition.composeReduced,
      castCoefficients, fromCoefficients_empty]
  | cons coefficient tail ih =>
      simp only [fastComposeDouble, castCoefficients]
      rw [fast_reduce_correct p fiber modulusValues _ cache monic
        modulusLength modulusDenotation cacheNonempty cacheCorrect,
        sourceIntegerAdd_correct,
        fast_reduce_correct p fiber modulusValues _ cache monic
          modulusLength modulusDenotation cacheNonempty cacheCorrect,
        SchoofKaratsuba.cast_karatsuba_correct, ih]
      have equivalent :
          fiber ∣ ((SEAAtkinComposition.composeReduced fiber
              (fromCoefficients (castCoefficients p value))
              (castCoefficients p tail) *
                fromCoefficients (castCoefficients p value)) %ₘ fiber +
                fromCoefficients (castCoefficients p [coefficient])) -
            (SEAAtkinComposition.composeReduced fiber
              (fromCoefficients (castCoefficients p value))
              (castCoefficients p tail) *
                fromCoefficients (castCoefficients p value) +
                fromCoefficients (castCoefficients p [coefficient])) := by
        convert dvd_modByMonic_sub
          (SEAAtkinComposition.composeReduced fiber
            (fromCoefficients (castCoefficients p value))
            (castCoefficients p tail) *
              fromCoefficients (castCoefficients p value)) fiber using 1
        ring
      rw [Polynomial.modByMonic_eq_of_dvd_sub monic equivalent]
      simp [SEAAtkinComposition.composeReduced, castCoefficients,
        fromCoefficients_cons, fromCoefficients_empty]

theorem fast_compose_double_at_root (p : Nat) [Fact (Nat.Prime p)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X])
    (modulusValues cache value coefficients : List Int) (root : K)
    (monic : fiber.Monic)
    (modulusLength : modulusValues.length = fiber.natDegree + 1)
    (modulusDenotation :
      fromCoefficients (castCoefficients p modulusValues) = fiber)
    (cacheNonempty : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣
      1 - fiber.reflect fiber.natDegree *
        fromCoefficients (castCoefficients p cache))
    (rootOfFiber : aeval root fiber = 0) :
    aeval root (fromCoefficients (castCoefficients p
      (fastComposeDouble p fiber.natDegree modulusValues cache value
        coefficients))) =
      aeval (aeval root (fromCoefficients (castCoefficients p value)))
        (fromCoefficients (castCoefficients p coefficients)) := by
  rw [fast_compose_double_refines_reduced p fiber modulusValues cache
    value coefficients monic modulusLength modulusDenotation cacheNonempty
    cacheCorrect,
    SEAAtkinComposition.compose_reduced_at_root fiber
      (fromCoefficients (castCoefficients p value))
      (castCoefficients p coefficients) root rootOfFiber,
    SEAAtkinHostList.from_coefficients_eq_schoof]

theorem fast_compose_double_initial_cache (p : Nat)
    [Fact (Nat.Prime p)] (fiber : (ZMod p)[X])
    (modulusValues value coefficients : List Int)
    (monic : fiber.Monic)
    (modulusLength : modulusValues.length = fiber.natDegree + 1)
    (modulusDenotation :
      fromCoefficients (castCoefficients p modulusValues) = fiber) :
    fromCoefficients (castCoefficients p
      (fastComposeDouble p fiber.natDegree modulusValues [1] value
        coefficients)) =
        SEAAtkinComposition.composeReduced fiber
          (fromCoefficients (castCoefficients p value))
          (castCoefficients p coefficients) := by
  exact fast_compose_double_refines_reduced p fiber modulusValues [1]
    value coefficients monic modulusLength modulusDenotation
    (by decide) (singleton_cache_correct p fiber monic)

theorem fast_compose_double_after_requests (p : Nat)
    [Fact (Nat.Prime p)] (fiber : (ZMod p)[X])
    (modulusValues value coefficients : List Int) (requests : List Nat)
    (monic : fiber.Monic)
    (modulusLength : modulusValues.length = fiber.natDegree + 1)
    (modulusDenotation :
      fromCoefficients (castCoefficients p modulusValues) = fiber) :
    let cache := SchoofNewtonCache.growCacheMany p
      modulusValues.reverse requests [1]
    fromCoefficients (castCoefficients p
      (fastComposeDouble p fiber.natDegree modulusValues cache value
        coefficients)) =
        SEAAtkinComposition.composeReduced fiber
          (fromCoefficients (castCoefficients p value))
          (castCoefficients p coefficients) := by
  have valid := arbitrary_cache_requests_correct p fiber modulusValues
    requests monic modulusLength modulusDenotation
  exact fast_compose_double_refines_reduced p fiber modulusValues
    (SchoofNewtonCache.growCacheMany p modulusValues.reverse requests [1])
    value coefficients monic modulusLength modulusDenotation
    valid.1 valid.2

end Cryptopals.SEAAtkinFastReduction
