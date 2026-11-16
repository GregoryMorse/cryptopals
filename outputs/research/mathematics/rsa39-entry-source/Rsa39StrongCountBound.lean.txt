import Rsa39StrongMonier

/-!
The geometric consequence of Monier's exact formula:
2^(omega(n)-1) * S(n) <= product(p | n, gcd(p-1,n-1)).
This is a proved finite count, not a published-theorem premise.
-/

namespace Cryptopals.Rsa39StrongCountBound

open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39StrongMonier

def coefficient (rank cutoff : Nat) : Nat :=
  1 + ∑ level ∈ Finset.range cutoff, 2^(level * rank)

def fermatProduct (modulus : Nat) : Nat :=
  ∏ prime ∈ modulus.primeFactors, (prime - 1).gcd (modulus - 1)

theorem coefficient_bound (rank cutoff : Nat) (hRank : 1 ≤ rank) (hCutoff : 1 ≤ cutoff) :
    2^(rank - 1) * coefficient rank cutoff ≤ 2^(cutoff * rank) := by
  induction cutoff with
  | zero => omega
  | succ cutoff ih =>
      by_cases hZero : cutoff = 0
      · subst cutoff
        have hBase : coefficient rank 1 = 2 := by simp [coefficient]
        rw [hBase, ← pow_succ, Nat.sub_add_cancel hRank]
        simp only [Nat.zero_add, one_mul]
        exact le_rfl
      · have hPrevious := ih (by omega)
        have hStep : coefficient rank (cutoff + 1) = coefficient rank cutoff + 2^(cutoff * rank) := by
          simp only [coefficient, Finset.sum_range_succ]
          omega
        have hDouble : 2^rank = 2^(rank - 1) + 2^(rank - 1) := by
          rw [← Nat.mul_two, ← pow_succ, Nat.sub_add_cancel hRank]
        have hOne : 1 ≤ 2^(rank - 1) := by
          have hPositive : 0 < (2 : Nat)^(rank - 1) := pow_pos (by decide) _
          omega
        rw [hStep, mul_add]
        calc
          2^(rank - 1) * coefficient rank cutoff + 2^(rank - 1) * 2^(cutoff * rank) ≤
              2^(cutoff * rank) + 2^(rank - 1) * 2^(cutoff * rank) := Nat.add_le_add_right hPrevious _
          _ = (1 + 2^(rank - 1)) * 2^(cutoff * rank) := by ring
          _ ≤ (2^(rank - 1) + 2^(rank - 1)) * 2^(cutoff * rank) :=
            Nat.mul_le_mul_right _ (Nat.add_le_add_right hOne _)
          _ = 2^((cutoff + 1) * rank) := by rw [← hDouble, ← pow_add]; congr 1; ring

theorem minimumCutoff_positive (modulus : Nat) (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1) :
    1 ≤ minimumCutoff modulus := by
  apply Nat.succ_le_of_lt
  apply (minimumCutoff_lt_iff modulus 0 (by omega)).mpr
  intro prime hMember
  have hPrime := Nat.prime_of_mem_primeFactors hMember
  have hDivides := Nat.dvd_of_mem_primeFactors hMember
  have hNotTwo : prime ≠ 2 := by
    intro hEqual
    rw [hEqual] at hDivides
    have := Nat.mod_eq_zero_of_dvd hDivides
    omega
  have hPrimeOdd := hPrime.eq_two_or_odd.resolve_left hNotTwo
  have hEven : 2 ∣ prime - 1 := Nat.dvd_of_mod_eq_zero (by omega)
  exact Nat.prime_two.factorization_pos_of_dvd (by have := hPrime.two_le; omega) hEven

theorem scaledOddProduct_le_fermatProduct (modulus : Nat) (hModulus : 3 ≤ modulus) :
    2^(minimumCutoff modulus * modulus.primeFactors.card) * oddGcdProduct modulus ≤
      fermatProduct modulus := by
  have hOdd := splitTwos_odd (modulus - 1) (by omega)
  have hSmallDivides : (splitTwos (modulus - 1)).1 * 2^(minimumCutoff modulus) ∣ modulus - 1 := by
    conv_rhs => rw [splitTwos_factor (modulus - 1)]
    exact Nat.mul_dvd_mul_left _ (Nat.pow_dvd_pow _ (minimumCutoff_le_shifts modulus hModulus))
  have hEach : ∀ prime ∈ modulus.primeFactors,
      2^(minimumCutoff modulus) * (prime - 1).gcd (splitTwos (modulus - 1)).1 ≤
        (prime - 1).gcd (modulus - 1) := by
    intro prime hMember
    have hPrime := Nat.prime_of_mem_primeFactors hMember
    have hPositive : 0 < prime - 1 := by have := hPrime.two_le; omega
    have hPowerDivides : 2^(minimumCutoff modulus) ∣ prime - 1 :=
      (Nat.prime_two.pow_dvd_iff_le_factorization (by omega)).mpr
        (minimumCutoff_le_each modulus prime (by omega) hMember)
    rw [← gcd_square_level (prime - 1) _ _ hOdd hPowerDivides]
    exact Nat.le_of_dvd (Nat.gcd_pos_of_pos_left _ hPositive)
      (Nat.dvd_gcd (Nat.gcd_dvd_left _ _) ((Nat.gcd_dvd_right _ _).trans hSmallDivides))
  calc
    2^(minimumCutoff modulus * modulus.primeFactors.card) * oddGcdProduct modulus =
        ∏ prime ∈ modulus.primeFactors,
          2^(minimumCutoff modulus) * (prime - 1).gcd (splitTwos (modulus - 1)).1 := by
      rw [Finset.prod_mul_distrib, Finset.prod_const, ← pow_mul]
      rfl
    _ ≤ fermatProduct modulus := Finset.prod_le_prod hEach

theorem strong_count_bound (modulus : Nat) (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1) :
    2^(modulus.primeFactors.card - 1) * (fullPassingSamples modulus).card ≤ fermatProduct modulus := by
  have hRank : 1 ≤ modulus.primeFactors.card :=
    Finset.card_pos.mpr (Nat.nonempty_primeFactors.mpr (by omega))
  have hCutoff := minimumCutoff_positive modulus hModulus hOdd
  rw [monier_formula modulus hModulus hOdd]
  change 2^(modulus.primeFactors.card - 1) *
    (coefficient modulus.primeFactors.card (minimumCutoff modulus) * oddGcdProduct modulus) ≤ _
  calc
    2^(modulus.primeFactors.card - 1) *
        (coefficient modulus.primeFactors.card (minimumCutoff modulus) * oddGcdProduct modulus) =
      (2^(modulus.primeFactors.card - 1) * coefficient modulus.primeFactors.card (minimumCutoff modulus)) *
        oddGcdProduct modulus := (Nat.mul_assoc _ _ _).symm
    _ ≤ 2^(minimumCutoff modulus * modulus.primeFactors.card) * oddGcdProduct modulus :=
      Nat.mul_le_mul_right _ (coefficient_bound _ _ hRank hCutoff)
    _ ≤ fermatProduct modulus := scaledOddProduct_le_fermatProduct modulus hModulus

end Cryptopals.Rsa39StrongCountBound
