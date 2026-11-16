import Rsa39StrongFactorCrt

/-!
The exact full source passing count as a product over every prime divisor
and a synchronized sum over source square levels. All local premises are
derived from the actual modulus and its unique prime-power factorization.
-/

namespace Cryptopals.Rsa39StrongFactorSum

open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39StrongCrt
open Cryptopals.Rsa39StrongGroupSource
open Cryptopals.Rsa39StrongLocalCutoff
open Cryptopals.Rsa39StrongFactorCrt

private theorem source_factor_facts (modulus prime : Nat) (hModulus : 3 ≤ modulus)
    (hOdd : modulus % 2 = 1) (hMember : prime ∈ modulus.primeFactors) :
    prime.Prime ∧ prime ≠ 2 ∧ 0 < modulus.factorization prime ∧
      ¬prime ∣ (splitTwos (modulus - 1)).1 := by
  have hPrime := Nat.prime_of_mem_primeFactors hMember
  have hDivides := Nat.dvd_of_mem_primeFactors hMember
  have hNotTwo : prime ≠ 2 := by
    intro hEqual
    rw [hEqual] at hDivides
    have hEven := Nat.mod_eq_zero_of_dvd hDivides
    omega
  exact ⟨hPrime, hNotTwo, hPrime.factorization_pos_of_dvd (by omega) hDivides,
    modulus_prime_not_oddPart modulus prime (by omega) hPrime hDivides⟩

theorem source_one_fiber (modulus prime : Nat) (hModulus : 3 ≤ modulus)
    (hOdd : modulus % 2 = 1) (hMember : prime ∈ modulus.primeFactors) :
    unitRootCount (prime ^ modulus.factorization prime) (splitTwos (modulus - 1)).1 false =
      (prime - 1).gcd (splitTwos (modulus - 1)).1 := by
  obtain ⟨hPrime, hNotTwo, hPositive, hNotPart⟩ := source_factor_facts modulus prime hModulus hOdd hMember
  have : NeZero (prime ^ modulus.factorization prime) := ⟨pow_ne_zero _ hPrime.ne_zero⟩
  rw [unitRootCount_eq]
  change (Cryptopals.Rsa39StrongRoots.powerRoots _ (1 : (ZMod _)ˣ)).card = _
  rw [primePower_one_root_count prime _ _ hPrime hNotTwo hPositive,
    primePower_gcd_without_repetition prime _ _ hPrime hNotPart]

theorem source_minus_fiber (modulus prime level : Nat) (hModulus : 3 ≤ modulus)
    (hOdd : modulus % 2 = 1) (hMember : prime ∈ modulus.primeFactors) :
    unitRootCount (prime ^ modulus.factorization prime)
      ((splitTwos (modulus - 1)).1 * 2^level) true =
      if level < (prime - 1).factorization 2 then
        (prime - 1).gcd ((splitTwos (modulus - 1)).1 * 2^level) else 0 := by
  obtain ⟨hPrime, hNotTwo, hPositive, hNotPart⟩ := source_factor_facts modulus prime hModulus hOdd hMember
  have : NeZero (prime ^ modulus.factorization prime) := ⟨pow_ne_zero _ hPrime.ne_zero⟩
  rw [unitRootCount_eq]
  exact primePower_minus_cutoff prime _ _ level hPrime hNotTwo hPositive
    (splitTwos_odd (modulus - 1) (by omega)) hNotPart

theorem full_base_factor_sum (modulus : Nat) (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1) :
    (fullPassingSamples modulus).card =
      (∏ prime ∈ modulus.primeFactors, (prime - 1).gcd (splitTwos (modulus - 1)).1) +
      ∑ level ∈ Finset.range (splitTwos (modulus - 1)).2,
        ∏ prime ∈ modulus.primeFactors,
          if level < (prime - 1).factorization 2 then
            (prime - 1).gcd ((splitTwos (modulus - 1)).1 * 2^level) else 0 := by
  have : NeZero modulus := ⟨by omega⟩
  have hSource : (fullPassingSamples modulus).card =
      unitRootCount modulus (splitTwos (modulus - 1)).1 false +
        ∑ level ∈ Finset.range (splitTwos (modulus - 1)).2,
          unitRootCount modulus ((splitTwos (modulus - 1)).1 * 2^level) true := by
    simpa only [unitRootCount_eq, Bool.false_eq_true, ite_false, ite_true] using
      source_root_sum modulus hModulus hOdd
  rw [hSource]
  congr 1
  · rw [unitRootCount_factorization modulus _ false (by omega)]
    apply Finset.prod_congr rfl
    intro prime hMember
    exact source_one_fiber modulus prime hModulus hOdd hMember
  · apply Finset.sum_congr rfl
    intro level _
    rw [unitRootCount_factorization modulus _ true (by omega)]
    apply Finset.prod_congr rfl
    intro prime hMember
    exact source_minus_fiber modulus prime level hModulus hOdd hMember

end Cryptopals.Rsa39StrongFactorSum
