import SEAAtkinSourceAgreement
import SchoofTwoPower

set_option autoImplicit false

/-! Exact low-first-array agreement between the Atkin source's binary
modular-power seed and the Python quotient object's fast-reduced binary
power route, under a valid Newton reciprocal cache. -/
namespace Cryptopals.SEAAtkinFastInitialPower

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAAtkinFastReduction SEAAtkinSourceAgreement

noncomputable def fastProduct (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal left right : List Int) : List Int :=
  fastReduce p modulusLow.length (modulusLow ++ [1])
    (SchoofKaratsuba.karatsuba left right) reciprocal

theorem fast_product_eq_source (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal left right : List Int)
    (cacheNonempty : 0 < reciprocal.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ reciprocal.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p reciprocal)) :
    fastProduct p modulusLow reciprocal left right =
      SchoofTwoPower.monicArrayProduct p modulusLow left right := by
  let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
  obtain ⟨monic, degree, lowDenotation⟩ :=
    SEAAtkinFiberInput.appended_unit_fiber p modulusLow
  have modulusLength : (modulusLow ++ [1]).length =
      fiber.natDegree + 1 := by
    simp only [List.length_append, List.length_singleton, fiber, degree]
  have fastPolynomial := fast_reduce_correct p fiber
    (modulusLow ++ [1]) (SchoofKaratsuba.karatsuba left right)
    reciprocal monic modulusLength rfl cacheNonempty cacheCorrect
  rw [degree, Polynomial.modByMonic_eq_mod _ monic,
    SchoofKaratsuba.cast_karatsuba_correct] at fastPolynomial
  have sourcePolynomial := SchoofTwoPower.monicArrayProduct_correct
    p fiber modulusLow left right monic degree.symm lowDenotation
  have polynomial :
      fromCoefficients (castCoefficients p
        (fastProduct p modulusLow reciprocal left right)) =
      fromCoefficients (castCoefficients p
        (SchoofTwoPower.monicArrayProduct p modulusLow left right)) :=
    fastPolynomial.trans sourcePolynomial.symm
  have canonical := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  unfold fastProduct at canonical
  rw [fast_reduce_canonical,
    SchoofTwoPower.monicArrayProduct,
    normalizeFieldArray_idempotent] at canonical
  exact canonical

noncomputable def fastPowerLoop (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int)
    (exponent : Nat) (acc base : List Int) : List Int :=
  if zero : exponent = 0 then acc
  else
    let nextAcc := if exponent % 2 = 1 then
      fastProduct p modulusLow reciprocal acc base else acc
    fastPowerLoop p modulusLow reciprocal (exponent / 2)
      nextAcc (fastProduct p modulusLow reciprocal base base)
termination_by exponent
decreasing_by
  exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

theorem fast_power_loop_eq_source (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int)
    (cacheNonempty : 0 < reciprocal.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ reciprocal.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p reciprocal))
    (exponent : Nat) (acc base : List Int) :
    fastPowerLoop p modulusLow reciprocal exponent acc base =
      SchoofTwoPower.monicArrayPowerLoop p modulusLow exponent acc base := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h n ih =>
      by_cases zero : n = 0
      · subst n
        simp [fastPowerLoop, SchoofTwoPower.monicArrayPowerLoop]
      · have smaller : n / 2 < n :=
          Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)
        rw [fastPowerLoop, SchoofTwoPower.monicArrayPowerLoop]
        simp only [dite_eq_right zero]
        rw [fast_product_eq_source p modulusLow reciprocal base base
          cacheNonempty cacheCorrect]
        by_cases odd : n % 2 = 1
        · simp only [ite_eq_left odd]
          rw [fast_product_eq_source p modulusLow reciprocal acc base
            cacheNonempty cacheCorrect]
          exact ih (n / 2) smaller _ _
        · simp only [ite_eq_right odd]
          exact ih (n / 2) smaller _ _

noncomputable def fastPowerX (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (exponent : Nat) : List Int :=
  fastPowerLoop p modulusLow reciprocal exponent [1] [0, 1]

theorem fast_power_x_eq_source (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (exponent : Nat)
    (cacheNonempty : 0 < reciprocal.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ reciprocal.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p reciprocal)) :
    fastPowerX p modulusLow reciprocal exponent =
      SchoofTwoPower.monicArrayPowerX p modulusLow exponent := by
  exact fast_power_loop_eq_source p modulusLow reciprocal
    cacheNonempty cacheCorrect exponent [1] [0, 1]

theorem fast_power_x_initial_cache (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (exponent : Nat) :
    fastPowerX p modulusLow [1] exponent =
      SchoofTwoPower.monicArrayPowerX p modulusLow exponent := by
  let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
  have monic : fiber.Monic :=
    (SEAAtkinFiberInput.appended_unit_fiber p modulusLow).1
  have correct := singleton_cache_correct p fiber monic
  exact fast_power_x_eq_source p modulusLow [1] exponent
    (by decide) correct

end Cryptopals.SEAAtkinFastInitialPower
