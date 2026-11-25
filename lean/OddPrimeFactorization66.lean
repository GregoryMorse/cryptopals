import TonelliNonresidueSearch66

set_option autoImplicit false

namespace Cryptopals.OddPrimeFactorization66

/-- Repeated halving of any positive natural number reaches an odd factor. -/
theorem factor_power_two (number : Nat) :
    0 < number →
      ∃ odd exponent : Nat,
        odd % 2 = 1 ∧ number = odd * 2 ^ exponent := by
  induction number using Nat.strong_induction_on with
  | h number ih =>
      intro positive
      by_cases odd : number % 2 = 1
      · exact ⟨number, 0, odd, by simp⟩
      · have even : number % 2 = 0 := by omega
        have halfPositive : 0 < number / 2 := by omega
        have halfSmaller : number / 2 < number := by omega
        obtain ⟨factor, exponent, factorOdd, decomposed⟩ :=
          ih (number / 2) halfSmaller halfPositive
        refine ⟨factor, exponent + 1, factorOdd, ?_⟩
        calc
          number = (number / 2) * 2 := by omega
          _ = (factor * 2 ^ exponent) * 2 := by rw [decomposed]
          _ = factor * 2 ^ (exponent + 1) := by rw [pow_succ]; ring

/-- The exact decomposition required to initialize the odd-prime
    Tonelli-Shanks branch exists without a caller-supplied witness. -/
theorem prime_minus_one_decompose (p : Nat) [Fact p.Prime]
    (oddPrime : p ≠ 2) :
    ∃ odd exponent : Nat,
      0 < exponent ∧ odd % 2 = 1 ∧
      p - 1 = odd * 2 ^ exponent := by
  have primeBound : 2 ≤ p := (Fact.out : p.Prime).two_le
  have pAtLeastThree : 3 ≤ p := by omega
  have pOdd : p % 2 = 1 :=
    (Fact.out : p.Prime).eq_two_or_odd.resolve_left oddPrime
  obtain ⟨odd, exponent, oddParity, decomposition⟩ :=
    factor_power_two (p - 1) (by omega)
  have exponentPositive : 0 < exponent := by
    by_contra notPositive
    have zero : exponent = 0 := by omega
    simp only [zero, pow_zero, mul_one] at decomposition
    omega
  exact ⟨odd, exponent, exponentPositive, oddParity, decomposition⟩

end Cryptopals.OddPrimeFactorization66
