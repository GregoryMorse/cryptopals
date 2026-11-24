import PaddingFactorRecovery48

set_option autoImplicit false

namespace Cryptopals.PaddingNonunitRecovery48
open Cryptopals.ModularArithmetic
open Cryptopals.PaddingNonunitPower48
open Cryptopals.PaddingFactorRecovery48

/-- The zero ciphertext has a separate, exact recovery path. -/
def recoverNonunit (ciphertext exponent modulus : Nat) : Nat :=
  if ciphertext = 0 then 0 else recoverFromFactor ciphertext exponent modulus

theorem positive_nonunit_ciphertext_ne_zero (message exponent p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent)
    (positiveMessage : 0 < message) (inside : message < p * q)
    (nonunit : ¬Nat.Coprime message (p * q)) :
    powMod message exponent (p * q) ≠ 0 := by
  intro zeroCiphertext
  have factor := two_prime_nonunit_reveals_factor message exponent p q
    primeP primeQ distinct positiveExponent positiveMessage inside nonunit
  have powerZero : message ^ exponent % (p * q) = 0 := by
    simpa only [powMod_eq] using zeroCiphertext
  have divisor : Nat.gcd 0 (p * q) = p ∨ Nat.gcd 0 (p * q) = q := by
    simpa only [powerZero] using factor
  have pLarge : 1 < p := primeP.one_lt
  have qLarge : 1 < q := primeQ.one_lt
  simp only [Nat.gcd_zero_left] at divisor
  rcases divisor with left | right
  · nlinarith
  · nlinarith

/-- Every nonunit residue, including zero, is recovered after a positive
    exponent under the stated two-prime exponent relation. -/
theorem nonunit_recovers_including_zero (message exponent p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent)
    (inside : message < p * q)
    (nonunit : ¬Nat.Coprime message (p * q))
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    recoverNonunit (powMod message exponent (p * q)) exponent (p * q) = message := by
  by_cases zeroMessage : message = 0
  · subst message
    have exponentNeZero : exponent ≠ 0 := by omega
    simp [recoverNonunit, powMod_eq, zero_pow exponentNeZero]
  · have positiveMessage : 0 < message := Nat.pos_of_ne_zero zeroMessage
    have nonzeroCiphertext := positive_nonunit_ciphertext_ne_zero message exponent p q
      primeP primeQ distinct positiveExponent positiveMessage inside nonunit
    simpa [recoverNonunit, nonzeroCiphertext] using
      nonunit_factor_recovers message exponent p q
      primeP primeQ distinct positiveExponent positiveMessage inside nonunit
      largePeriod coprimeExponent

end Cryptopals.PaddingNonunitRecovery48
