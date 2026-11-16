import Rsa39StrongCountBound

/-!
The full-base strong-liar quarter count for every odd composite n >= 3.
Prime powers and products with repeated factors use the larger n-1
denominator. For two distinct squarefree factors both Fermat gcds coincide;
their distinctness gives the missing factor two without a 2-adic case split.
-/

namespace Cryptopals.Rsa39StrongQuarter

open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39StrongCountBound

def radicalTotient (modulus : Nat) : Nat := ∏ prime ∈ modulus.primeFactors, (prime - 1)

theorem fermatProduct_le_radicalTotient (modulus : Nat) :
    fermatProduct modulus ≤ radicalTotient modulus := by
  simp only [fermatProduct, radicalTotient]
  apply Finset.prod_le_prod (s := modulus.primeFactors)
    (f := fun prime : Nat => (prime - 1).gcd (modulus - 1)) (g := fun prime : Nat => prime - 1)
  intro prime hMember
  have hPrime := Nat.prime_of_mem_primeFactors hMember
  exact Nat.le_of_dvd (by have := hPrime.two_le; omega) (Nat.gcd_dvd_left _ _)

theorem radicalTotient_lt_modulus (modulus : Nat) (hModulus : 1 < modulus) :
    radicalTotient modulus < modulus := by
  simp only [radicalTotient]
  conv_rhs => rw [Nat.prod_primeFactors_pow_factorization (by omega : modulus ≠ 0)]
  apply Finset.prod_lt_prod_of_nonempty₀ (s := modulus.primeFactors)
    (f := fun prime : Nat => prime - 1) (g := fun prime : Nat => prime ^ modulus.factorization prime)
  · intro prime hMember
    have := (Nat.prime_of_mem_primeFactors hMember).two_le
    omega
  · intro prime hMember
    have hPrime := Nat.prime_of_mem_primeFactors hMember
    have hPositive := hPrime.factorization_pos_of_dvd (by omega) (Nat.dvd_of_mem_primeFactors hMember)
    exact lt_of_lt_of_le (by have := hPrime.two_le; omega)
      (Nat.le_self_pow hPositive.ne' prime)
  · exact Nat.nonempty_primeFactors.mpr hModulus

theorem two_gcd_square_le_product (first second : Nat) (hFirst : 0 < first)
    (hSecond : 0 < second) (hDifferent : first ≠ second) :
    2 * (first.gcd second)^2 ≤ first * second := by
  wlog hOrder : first < second generalizing first second
  · have hReverse := this second first hSecond hFirst hDifferent.symm (by omega)
    simpa only [Nat.gcd_comm second first, Nat.mul_comm second first] using hReverse
  have hGcdPositive : 0 < first.gcd second := Nat.gcd_pos_of_pos_left _ hFirst
  have hLe : first.gcd second ≤ first := Nat.le_of_dvd hFirst (Nat.gcd_dvd_left _ _)
  obtain ⟨quotient, hQuotient⟩ := Nat.gcd_dvd_right first second
  have hAtLeastTwo : 2 ≤ quotient := by nlinarith
  have hDouble : 2 * first.gcd second ≤ second := by nlinarith
  calc
    2 * (first.gcd second)^2 = first.gcd second * (2 * first.gcd second) := by ring
    _ ≤ first * second := Nat.mul_le_mul hLe hDouble

private theorem gcd_product_predecessor (first second : Nat) (hFirst : 1 ≤ first) (hSecond : 1 ≤ second) :
    (first - 1).gcd (first * second - 1) = (first - 1).gcd (second - 1) := by
  have hProduct : 1 ≤ first * second := Nat.mul_le_mul hFirst hSecond
  have hDecompose : first * second - 1 = (first - 1) * second + (second - 1) := by
    nlinarith [Nat.sub_add_cancel hFirst, Nat.sub_add_cancel hSecond, Nat.sub_add_cancel hProduct]
  rw [hDecompose, Nat.gcd_mul_left_add_right]

private theorem repeated_power_lower (first second firstExponent secondExponent : Nat)
    (hFirst : 3 ≤ first) (hSecond : 3 ≤ second)
    (hFirstExponent : 1 ≤ firstExponent) (hSecondExponent : 1 ≤ secondExponent)
    (hRepeat : firstExponent ≠ 1 ∨ secondExponent ≠ 1) :
    3 * first * second ≤ first^firstExponent * second^secondExponent := by
  have hFirstPower : first ≤ first^firstExponent := Nat.le_self_pow (by omega) _
  have hSecondPower : second ≤ second^secondExponent := Nat.le_self_pow (by omega) _
  by_cases hFirstTwo : 2 ≤ firstExponent
  · have hSquare : first^2 ≤ first^firstExponent := Nat.le_of_dvd (by positivity)
      (Nat.pow_dvd_pow first hFirstTwo)
    have hTriple : 3 * first ≤ first^firstExponent := by
      nlinarith [Nat.mul_le_mul_right first hFirst]
    exact Nat.mul_le_mul hTriple hSecondPower
  · have hSecondTwo : 2 ≤ secondExponent := by omega
    have hSquare : second^2 ≤ second^secondExponent := Nat.le_of_dvd (by positivity)
      (Nat.pow_dvd_pow second hSecondTwo)
    have hTriple : 3 * second ≤ second^secondExponent := by
      nlinarith [Nat.mul_le_mul_right second hSecond]
    have := Nat.mul_le_mul hFirstPower hTriple
    nlinarith

private theorem prime_lower (modulus prime : Nat) (hOdd : modulus % 2 = 1)
    (hMember : prime ∈ modulus.primeFactors) : 3 ≤ prime := by
  have hPrime := Nat.prime_of_mem_primeFactors hMember
  have hDivides := Nat.dvd_of_mem_primeFactors hMember
  have hNotTwo : prime ≠ 2 := by
    intro hEqual
    rw [hEqual] at hDivides
    have := Nat.mod_eq_zero_of_dvd hDivides
    omega
  have := hPrime.two_le
  omega

private theorem quarter_rank_one (modulus : Nat) (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1)
    (hComposite : ¬modulus.Prime) (hRank : modulus.primeFactors.card = 1) :
    4 * (fullPassingSamples modulus).card ≤ modulus - 1 := by
  obtain ⟨prime, hSet⟩ := Finset.card_eq_one.mp hRank
  have hMember : prime ∈ modulus.primeFactors := by simp [hSet]
  have hPrime := Nat.prime_of_mem_primeFactors hMember
  have hLower := prime_lower modulus prime hOdd hMember
  have hPositive := hPrime.factorization_pos_of_dvd (by omega) (Nat.dvd_of_mem_primeFactors hMember)
  have hShape : modulus = prime ^ modulus.factorization prime := by
    conv_lhs => rw [Nat.prod_primeFactors_pow_factorization (by omega : modulus ≠ 0)]
    rw [hSet, Finset.prod_singleton]
  have hTwo : 2 ≤ modulus.factorization prime := by
    by_contra hSmall
    have hOne : modulus.factorization prime = 1 := by omega
    have hEqual : modulus = prime := by simpa only [hOne, pow_one] using hShape
    exact hComposite (hEqual.symm ▸ hPrime)
  have hCount := strong_count_bound modulus hModulus hOdd
  have hRadical := fermatProduct_le_radicalTotient modulus
  simp only [hRank, Nat.sub_self, pow_zero, one_mul] at hCount
  simp only [radicalTotient, hSet, Finset.prod_singleton] at hRadical
  have hSquare : prime^2 ≤ modulus := by
    calc
      prime^2 ≤ prime ^ modulus.factorization prime :=
        Nat.le_of_dvd (pow_pos hPrime.pos _) (Nat.pow_dvd_pow prime hTwo)
      _ = modulus := hShape.symm
  have hMultiply := Nat.mul_le_mul_right (prime - 1) (show 4 ≤ prime + 1 by omega)
  nlinarith [Nat.sub_add_cancel hPrime.one_le, Nat.sub_add_cancel (show 1 ≤ modulus by omega)]

private theorem quarter_rank_two (modulus : Nat) (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1)
    (hRank : modulus.primeFactors.card = 2) :
    4 * (fullPassingSamples modulus).card ≤ modulus - 1 := by
  obtain ⟨first, second, hDifferent, hSet⟩ := Finset.card_eq_two.mp hRank
  have hFirstMember : first ∈ modulus.primeFactors := by simp [hSet]
  have hSecondMember : second ∈ modulus.primeFactors := by simp [hSet]
  have hFirst := Nat.prime_of_mem_primeFactors hFirstMember
  have hSecond := Nat.prime_of_mem_primeFactors hSecondMember
  have hFirstLower := prime_lower modulus first hOdd hFirstMember
  have hSecondLower := prime_lower modulus second hOdd hSecondMember
  have hFirstExponent := hFirst.factorization_pos_of_dvd (by omega) (Nat.dvd_of_mem_primeFactors hFirstMember)
  have hSecondExponent := hSecond.factorization_pos_of_dvd (by omega) (Nat.dvd_of_mem_primeFactors hSecondMember)
  have hShape : modulus = first ^ modulus.factorization first * second ^ modulus.factorization second := by
    conv_lhs => rw [Nat.prod_primeFactors_pow_factorization (by omega : modulus ≠ 0)]
    rw [hSet, Finset.prod_pair hDifferent]
  have hCount := strong_count_bound modulus hModulus hOdd
  rw [hRank] at hCount
  change 2 * (fullPassingSamples modulus).card ≤ fermatProduct modulus at hCount
  simp only [fermatProduct, hSet, Finset.prod_pair hDifferent] at hCount
  have hPredecessor : modulus - 1 + 1 = modulus := Nat.sub_add_cancel (by omega)
  by_cases hSquarefree : modulus.factorization first = 1 ∧ modulus.factorization second = 1
  · have hProduct : modulus = first * second := by simpa only [hSquarefree.1, hSquarefree.2, pow_one] using hShape
    have hFirstGcd : (first - 1).gcd (modulus - 1) = (first - 1).gcd (second - 1) := by
      rw [hProduct, gcd_product_predecessor first second (by omega) (by omega)]
    have hSecondGcd : (second - 1).gcd (modulus - 1) = (first - 1).gcd (second - 1) := by
      rw [hProduct, Nat.mul_comm first second,
        gcd_product_predecessor second first (by omega) (by omega), Nat.gcd_comm]
    rw [hFirstGcd, hSecondGcd] at hCount
    have hGcdBound := two_gcd_square_le_product (first - 1) (second - 1) (by omega) (by omega) (by omega)
    nlinarith [Nat.sub_add_cancel hFirst.one_le, Nat.sub_add_cancel hSecond.one_le]
  · have hLower : 3 * first * second ≤ modulus := by
      rw [hShape]
      exact repeated_power_lower first second _ _ hFirstLower hSecondLower hFirstExponent hSecondExponent (by tauto)
    have hFirstBound : (first - 1).gcd (modulus - 1) ≤ first - 1 :=
      Nat.le_of_dvd (by omega) (Nat.gcd_dvd_left _ _)
    have hSecondBound : (second - 1).gcd (modulus - 1) ≤ second - 1 :=
      Nat.le_of_dvd (by omega) (Nat.gcd_dvd_left _ _)
    have hProductBound := Nat.mul_le_mul hFirstBound hSecondBound
    nlinarith [Nat.sub_add_cancel hFirst.one_le, Nat.sub_add_cancel hSecond.one_le]

theorem full_source_quarter (modulus : Nat) (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1)
    (hComposite : ¬modulus.Prime) :
    4 * (fullPassingSamples modulus).card ≤ modulus - 1 := by
  by_cases hOne : modulus.primeFactors.card = 1
  · exact quarter_rank_one modulus hModulus hOdd hComposite hOne
  by_cases hTwo : modulus.primeFactors.card = 2
  · exact quarter_rank_two modulus hModulus hOdd hTwo
  have hRankPositive := Finset.card_pos.mpr (Nat.nonempty_primeFactors.mpr (show 1 < modulus by omega))
  have hRank : 3 ≤ modulus.primeFactors.card := by omega
  have hPower : 4 ≤ 2^(modulus.primeFactors.card - 1) :=
    Nat.le_of_dvd (by positivity) (Nat.pow_dvd_pow 2 (show 2 ≤ modulus.primeFactors.card - 1 by omega))
  have hCount := strong_count_bound modulus hModulus hOdd
  have hRadical := fermatProduct_le_radicalTotient modulus
  have hSize := radicalTotient_lt_modulus modulus (by omega)
  have hScale := Nat.mul_le_mul_right (fullPassingSamples modulus).card hPower
  omega

end Cryptopals.Rsa39StrongQuarter
