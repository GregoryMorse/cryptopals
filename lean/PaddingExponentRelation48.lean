import Mathlib.Data.Nat.GCD.Basic
import Mathlib.Data.Nat.Prime.Basic

set_option autoImplicit false

namespace Cryptopals.PaddingExponentRelation48

/-- The exact RSA exponent relation itself entails coprimality with the
    period; no independent primality-testing or key-generation premise is
    needed for this arithmetic fact. -/
theorem exponent_relation_gcd_one (exponent inverseExponent repetitions period : Nat)
    (relation : exponent * inverseExponent = 1 + repetitions * period) :
    Nat.gcd exponent period = 1 := by
  let common := Nat.gcd exponent period
  have dividesExponent : common ∣ exponent := Nat.gcd_dvd_left _ _
  have dividesPeriod : common ∣ period := Nat.gcd_dvd_right _ _
  have dividesProduct : common ∣ exponent * inverseExponent :=
    dvd_mul_of_dvd_left dividesExponent _
  have dividesTail : common ∣ repetitions * period :=
    dvd_mul_of_dvd_right dividesPeriod _
  have dividesOne : common ∣ 1 := by
    apply (Nat.dvd_add_iff_right dividesTail).mpr
    have sumDivides : common ∣ 1 + repetitions * period := by
      rw [← relation]
      exact dividesProduct
    simpa only [Nat.add_comm] using sumDivides
  exact Nat.dvd_one.mp dividesOne

theorem exponent_relation_positive (exponent inverseExponent repetitions period : Nat)
    (relation : exponent * inverseExponent = 1 + repetitions * period) :
    0 < exponent := by
  by_contra notPositive
  have zero : exponent = 0 := by omega
  simp [zero] at relation
  omega

theorem distinct_prime_period_large (p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q) :
    1 < (p - 1) * (q - 1) := by
  have pLarge := primeP.one_lt
  have qLarge := primeQ.one_lt
  have pTwo : 2 ≤ p := by omega
  have qTwo : 2 ≤ q := by omega
  by_cases pEqualsTwo : p = 2
  · have qThree : 3 ≤ q := by omega
    subst p
    simp only [Nat.reduceSubDiff, one_mul]
    omega
  · have pThree : 3 ≤ p := by omega
    have pTerm : 2 ≤ p - 1 := by omega
    have qTerm : 1 ≤ q - 1 := by omega
    have product := Nat.mul_le_mul pTerm qTerm
    omega

end Cryptopals.PaddingExponentRelation48
