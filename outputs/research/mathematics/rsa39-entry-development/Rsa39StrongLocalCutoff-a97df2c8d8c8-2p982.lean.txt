import Rsa39StrongInvolution
import Mathlib.Data.Nat.Factorization.Basic

/-!
The local root law in the source's square-level coordinates. Odd-prime
power repetitions contribute no passing multiplicity, and a negative-one
fiber is nonempty precisely below the local two-adic cutoff. A prime
divisor of the tested modulus cannot divide its `n-1` odd part.
-/

namespace Cryptopals.Rsa39StrongLocalCutoff

open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39StrongRoots
open Cryptopals.Rsa39StrongInvolution

theorem coprime_factor_gcd (first second other : Nat) (hCoprime : first.Coprime other) :
    (first * second).gcd other = second.gcd other := by
  apply Nat.dvd_antisymm
  · apply Nat.dvd_gcd
    · have hDivisorCoprime : ((first * second).gcd other).Coprime first :=
        (hCoprime.coprime_dvd_right (Nat.gcd_dvd_right (first * second) other)).symm
      exact hDivisorCoprime.dvd_of_dvd_mul_left (Nat.gcd_dvd_left (first * second) other)
    · exact Nat.gcd_dvd_right (first * second) other
  · exact Nat.dvd_gcd
      (dvd_mul_of_dvd_right (Nat.gcd_dvd_left second other) first)
      (Nat.gcd_dvd_right second other)

theorem two_dvd_div_gcd_iff (card oddPart level : Nat) (hCard : 0 < card)
    (hOdd : oddPart % 2 = 1) :
    2 ∣ card / card.gcd (oddPart * 2^level) ↔ level < card.factorization 2 := by
  have hPart : oddPart ≠ 0 := by omega
  have hRaw : oddPart * 2^level ≠ 0 := Nat.mul_ne_zero hPart (pow_ne_zero _ (by decide : (2 : Nat) ≠ 0))
  have hGcd : 0 < card.gcd (oddPart * 2^level) := Nat.gcd_pos_of_pos_left _ hCard
  have hQuotient : card / card.gcd (oddPart * 2^level) ≠ 0 :=
    (Nat.div_pos (Nat.le_of_dvd hCard (Nat.gcd_dvd_left _ _)) hGcd).ne'
  have hNotTwo : ¬2 ∣ oddPart := by
    intro hDivides
    have := Nat.mod_eq_zero_of_dvd hDivides
    omega
  have hRawVal : (oddPart * 2^level).factorization 2 = level := by
    rw [Nat.factorization_mul hPart (pow_ne_zero _ (by decide : (2 : Nat) ≠ 0)),
      Finsupp.add_apply, Nat.factorization_eq_zero_of_not_dvd hNotTwo,
      Nat.factorization_pow_self Nat.prime_two, zero_add]
  have hQuotientVal : (card / card.gcd (oddPart * 2^level)).factorization 2 =
      card.factorization 2 - min (card.factorization 2) level := by
    rw [Nat.factorization_div (Nat.gcd_dvd_left _ _), Finsupp.tsub_apply,
      Nat.factorization_gcd hCard.ne' hRaw, Finsupp.inf_apply, hRawVal]
  rw [Nat.prime_two.dvd_iff_one_le_factorization hQuotient, hQuotientVal]
  omega

theorem primePower_gcd_without_repetition (prime exponent power : Nat)
    (hPrime : prime.Prime) (hNotDivides : ¬prime ∣ power) :
    (prime ^ (exponent - 1) * (prime - 1)).gcd power = (prime - 1).gcd power :=
  coprime_factor_gcd _ _ _ ((hPrime.coprime_iff_not_dvd.mpr hNotDivides).pow_left _)

theorem modulus_prime_not_oddPart (modulus prime : Nat) (hModulus : 1 < modulus)
    (hPrime : prime.Prime) (hDivides : prime ∣ modulus) :
    ¬prime ∣ (splitTwos (modulus - 1)).1 := by
  intro hPart
  have hPredecessor : prime ∣ modulus - 1 := by
    rw [splitTwos_factor (modulus - 1)]
    exact dvd_mul_of_dvd_left hPart _
  have hOne := Nat.dvd_sub hDivides hPredecessor
  have hDifference : modulus - (modulus - 1) = 1 := by omega
  rw [hDifference] at hOne
  exact hPrime.not_dvd_one hOne

theorem primePower_minus_cutoff (prime exponent oddPart level : Nat) [NeZero (prime ^ exponent)]
    (hPrime : prime.Prime) (hOddPrime : prime ≠ 2) (hPositive : 0 < exponent)
    (hOddPart : oddPart % 2 = 1) (hNotDivides : ¬prime ∣ oddPart) :
    (powerRoots (oddPart * 2^level) (-1 : (ZMod (prime ^ exponent))ˣ)).card =
      if level < (prime - 1).factorization 2 then (prime - 1).gcd (oddPart * 2^level) else 0 := by
  have hPrimeLower : 3 ≤ prime := by have := hPrime.two_le; omega
  have hNotPower : ¬prime ∣ oddPart * 2^level := by
    intro hDivides
    rcases hPrime.dvd_mul.mp hDivides with hPart | hPower
    · exact hNotDivides hPart
    · exact hOddPrime ((Nat.prime_dvd_prime_iff_eq hPrime Nat.prime_two).mp
        (hPrime.dvd_of_dvd_pow hPower))
  have hPowerNotTwo : ¬2 ∣ prime ^ (exponent - 1) := by
    intro hPower
    have hPrimeTwo := Nat.prime_two.dvd_of_dvd_pow hPower
    have hMod := Nat.mod_eq_zero_of_dvd hPrimeTwo
    have hOddMod := hPrime.eq_two_or_odd.resolve_left hOddPrime
    omega
  have hCard : 0 < prime ^ (exponent - 1) * (prime - 1) :=
    Nat.mul_pos (pow_pos hPrime.pos _) (by omega)
  have hVal : (prime ^ (exponent - 1) * (prime - 1)).factorization 2 =
      (prime - 1).factorization 2 := by
    rw [Nat.factorization_mul (pow_ne_zero _ hPrime.ne_zero) (by omega),
      Finsupp.add_apply, Nat.factorization_eq_zero_of_not_dvd hPowerNotTwo, zero_add]
  have hCutoff : (2 ∣ (prime ^ (exponent - 1) * (prime - 1)) /
      (prime ^ (exponent - 1) * (prime - 1)).gcd (oddPart * 2^level)) ↔
        level < (prime - 1).factorization 2 := by
    rw [two_dvd_div_gcd_iff _ oddPart level hCard hOddPart, hVal]
  rw [primePower_minus_one_root_count prime exponent _ hPrime hOddPrime hPositive]
  simp only [hCutoff]
  rw [primePower_gcd_without_repetition prime exponent _ hPrime hNotPower]

end Cryptopals.Rsa39StrongLocalCutoff
