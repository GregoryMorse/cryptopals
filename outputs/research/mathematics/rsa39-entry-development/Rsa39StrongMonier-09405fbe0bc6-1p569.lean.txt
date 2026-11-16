import Rsa39StrongFactorSum
import Mathlib.Algebra.BigOperators.ModEq
import Mathlib.Data.Finset.Lattice.Fold

/-!
Monier's exact strong-liar formula for the actual source base set. Every
prime-power factor is included, all negative-one factors share one square
level, and the minimum local cutoff is proved no larger than the source
square-loop length. No root-count or quarter-bound premise remains.
-/

namespace Cryptopals.Rsa39StrongMonier

open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39StrongLocalCutoff
open Cryptopals.Rsa39StrongFactorSum

def minimumCutoff (modulus : Nat) : Nat :=
  if hFactors : modulus.primeFactors.Nonempty then
    modulus.primeFactors.inf' hFactors (fun prime => (prime - 1).factorization 2)
  else 0

def oddGcdProduct (modulus : Nat) : Nat :=
  ∏ prime ∈ modulus.primeFactors, (prime - 1).gcd (splitTwos (modulus - 1)).1

def negativeLevelProduct (modulus level : Nat) : Nat :=
  ∏ prime ∈ modulus.primeFactors,
    if level < (prime - 1).factorization 2 then
      (prime - 1).gcd ((splitTwos (modulus - 1)).1 * 2^level) else 0

theorem minimumCutoff_lt_iff (modulus level : Nat) (hModulus : 1 < modulus) :
    level < minimumCutoff modulus ↔
      ∀ prime ∈ modulus.primeFactors, level < (prime - 1).factorization 2 := by
  have hFactors := Nat.nonempty_primeFactors.mpr hModulus
  simp only [minimumCutoff, dite_eq_left hFactors, Finset.lt_inf'_iff]

theorem minimumCutoff_le_each (modulus prime : Nat) (hModulus : 1 < modulus)
    (hMember : prime ∈ modulus.primeFactors) :
    minimumCutoff modulus ≤ (prime - 1).factorization 2 := by
  have hFactors := Nat.nonempty_primeFactors.mpr hModulus
  rw [minimumCutoff, dite_eq_left hFactors]
  exact Finset.inf'_le _ hMember

theorem splitTwos_factorization_two (value : Nat) (hPositive : 0 < value) :
    value.factorization 2 = (splitTwos value).2 := by
  have hOdd := splitTwos_odd value hPositive
  have hPart : (splitTwos value).1 ≠ 0 := by omega
  have hNotTwo : ¬2 ∣ (splitTwos value).1 := by
    intro hDivides
    have := Nat.mod_eq_zero_of_dvd hDivides
    omega
  conv_lhs => rw [splitTwos_factor value]
  rw [Nat.factorization_mul hPart (pow_ne_zero _ (by decide : (2 : Nat) ≠ 0)),
    Finsupp.add_apply, Nat.factorization_eq_zero_of_not_dvd hNotTwo,
    Nat.factorization_pow_self Nat.prime_two, zero_add]

theorem minimumCutoff_le_shifts (modulus : Nat) (hModulus : 3 ≤ modulus) :
    minimumCutoff modulus ≤ (splitTwos (modulus - 1)).2 := by
  have hEach : ∀ prime ∈ modulus.primeFactors,
      Nat.ModEq (2 ^ minimumCutoff modulus) 1 prime := by
    intro prime hMember
    have hPrime := Nat.prime_of_mem_primeFactors hMember
    have hDvd : 2 ^ minimumCutoff modulus ∣ prime - 1 :=
      (Nat.prime_two.pow_dvd_iff_le_factorization (by have := hPrime.two_le; omega)).mpr
        (minimumCutoff_le_each modulus prime (by omega) hMember)
    exact (Nat.modEq_iff_dvd' hPrime.one_le).mpr hDvd
  have hProduct : Nat.ModEq (2 ^ minimumCutoff modulus)
      (∏ prime ∈ modulus.primeFactors, prime ^ modulus.factorization prime) 1 := by
    apply Nat.ModEq.prod_one
    intro prime hMember
    simpa only [one_pow] using (hEach prime hMember).symm.pow (modulus.factorization prime)
  rw [← Nat.prod_primeFactors_pow_factorization (by omega : modulus ≠ 0)] at hProduct
  have hDivides : 2 ^ minimumCutoff modulus ∣ modulus - 1 :=
    (Nat.modEq_iff_dvd' (by omega : 1 ≤ modulus)).mp hProduct.symm
  have hBound := (Nat.prime_two.pow_dvd_iff_le_factorization (by omega : modulus - 1 ≠ 0)).mp hDivides
  rwa [splitTwos_factorization_two (modulus - 1) (by omega)] at hBound

theorem gcd_square_level (number oddPart level : Nat) (hOdd : oddPart % 2 = 1)
    (hDivides : 2^level ∣ number) :
    number.gcd (oddPart * 2^level) = 2^level * number.gcd oddPart := by
  have hNotTwo : ¬2 ∣ oddPart := by
    intro hDivides
    have := Nat.mod_eq_zero_of_dvd hDivides
    omega
  have hCoprime : (2^level).Coprime oddPart :=
    (Nat.prime_two.coprime_iff_not_dvd.mpr hNotTwo).pow_left level
  obtain ⟨quotient, rfl⟩ := hDivides
  rw [coprime_factor_gcd _ _ _ hCoprime]
  rw [mul_comm (2^level) quotient, Nat.gcd_mul_right, mul_comm]

theorem negativeLevelProduct_eq (modulus level : Nat) (hModulus : 3 ≤ modulus) :
    negativeLevelProduct modulus level =
      if level < minimumCutoff modulus then
        2^(level * modulus.primeFactors.card) * oddGcdProduct modulus else 0 := by
  classical
  by_cases hBelow : level < minimumCutoff modulus
  · rw [ite_eq_left hBelow]
    have hEach := (minimumCutoff_lt_iff modulus level (by omega)).mp hBelow
    have hProducts : negativeLevelProduct modulus level =
        ∏ prime ∈ modulus.primeFactors,
          2^level * (prime - 1).gcd (splitTwos (modulus - 1)).1 := by
      apply Finset.prod_congr rfl
      intro prime hMember
      have hPrime := Nat.prime_of_mem_primeFactors hMember
      have hDivides : 2^level ∣ prime - 1 :=
        (Nat.prime_two.pow_dvd_iff_le_factorization (by have := hPrime.two_le; omega)).mpr
          (Nat.le_of_lt (hEach prime hMember))
      rw [ite_eq_left (hEach prime hMember)]
      exact gcd_square_level (prime - 1) _ level
        (splitTwos_odd (modulus - 1) (by omega)) hDivides
    rw [hProducts, Finset.prod_mul_distrib, Finset.prod_const, ← pow_mul]
    rfl
  · rw [ite_eq_right hBelow]
    have hNotAll : ¬∀ prime ∈ modulus.primeFactors, level < (prime - 1).factorization 2 :=
      fun hAll => hBelow ((minimumCutoff_lt_iff modulus level (by omega)).mpr hAll)
    simp only [not_forall, not_lt] at hNotAll
    obtain ⟨prime, hMember, hBad⟩ := hNotAll
    apply Finset.prod_eq_zero_iff.mpr
    exact ⟨prime, hMember, by rw [ite_eq_right (by omega)]⟩

theorem monier_formula (modulus : Nat) (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1) :
    (fullPassingSamples modulus).card =
      (1 + ∑ level ∈ Finset.range (minimumCutoff modulus), 2^(level * modulus.primeFactors.card)) *
        oddGcdProduct modulus := by
  have hSource : (fullPassingSamples modulus).card = oddGcdProduct modulus +
      ∑ level ∈ Finset.range (splitTwos (modulus - 1)).2, negativeLevelProduct modulus level :=
    full_base_factor_sum modulus hModulus hOdd
  have hStages : (∑ level ∈ Finset.range (splitTwos (modulus - 1)).2, negativeLevelProduct modulus level) =
      ∑ level ∈ Finset.range (splitTwos (modulus - 1)).2,
        if level < minimumCutoff modulus then
          2^(level * modulus.primeFactors.card) * oddGcdProduct modulus else 0 := by
    apply Finset.sum_congr rfl
    intro level _
    exact negativeLevelProduct_eq modulus level hModulus
  have hFilter : ((Finset.range (splitTwos (modulus - 1)).2).filter
      (fun level => level < minimumCutoff modulus)) = Finset.range (minimumCutoff modulus) := by
    have hLe := minimumCutoff_le_shifts modulus hModulus
    ext level
    simp only [Finset.mem_filter, Finset.mem_range]
    omega
  have hTruncate : (∑ level ∈ Finset.range (splitTwos (modulus - 1)).2,
      if level < minimumCutoff modulus then
        2^(level * modulus.primeFactors.card) * oddGcdProduct modulus else 0) =
      ∑ level ∈ Finset.range (minimumCutoff modulus),
        2^(level * modulus.primeFactors.card) * oddGcdProduct modulus := by
    rw [← Finset.sum_filter, hFilter]
  rw [hSource, hStages, hTruncate, add_mul, one_mul, Finset.sum_mul]

end Cryptopals.Rsa39StrongMonier
