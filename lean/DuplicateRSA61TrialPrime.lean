import DuplicateRSA61FactorTables

set_option autoImplicit false

/-! The exact, bounded trial-division test used for the small RSA subgroup
factors. The hosts scan divisors while d*d <= n; this equivalent finite
range uses `Nat.sqrt n` to expose the proof boundary directly. -/
namespace Cryptopals.DuplicateRSA61TrialPrime

open DuplicateRSA61FactorTables

def trialPrime (n : Nat) : Bool :=
  decide (2 <= n /\
    ∀ divisor : Fin (n.sqrt + 1),
      2 <= divisor.val → n % divisor.val ≠ 0)

theorem trial_guard_iff (n divisor : Nat) :
    divisor < n.sqrt + 1 ↔ divisor * divisor <= n := by
  exact Nat.lt_succ_iff.trans Nat.le_sqrt

theorem trial_prime_iff (n : Nat) :
    trialPrime n = true ↔ n.Prime := by
  simp only [trialPrime, decide_eq_true_eq]
  rw [Nat.prime_def_le_sqrt]
  constructor
  · rintro ⟨atLeastTwo, scan⟩
    refine ⟨atLeastTwo, ?_⟩
    intro divisor atLeastTwoDivisor withinRoot divides
    exact scan ⟨divisor, by omega⟩ atLeastTwoDivisor
      (Nat.dvd_iff_mod_eq_zero.mp divides)
  · rintro ⟨atLeastTwo, noDivisor⟩
    refine ⟨atLeastTwo, ?_⟩
    intro divisor atLeastTwoDivisor zero
    exact noDivisor divisor.val atLeastTwoDivisor
      (by have := divisor.isLt; omega)
      (Nat.dvd_iff_mod_eq_zero.mpr zero)

theorem p_factor_table_passes_trial :
    ∀ factor ∈ pFactors, trialPrime factor = true := by
  intro factor member
  exact (trial_prime_iff factor).2 (p_factor_table_primes factor member)

theorem q_factor_table_passes_trial :
    ∀ factor ∈ qFactors, trialPrime factor = true := by
  intro factor member
  exact (trial_prime_iff factor).2 (q_factor_table_primes factor member)

end Cryptopals.DuplicateRSA61TrialPrime
