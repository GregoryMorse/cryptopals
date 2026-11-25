import FiniteCandidateSelection61
import Mathlib.Tactic.Linarith
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.FiniteOneWitnessBudget61

open FiniteCandidateSelection61

/-- The first two binomial terms, proved by elementary induction. -/
theorem power_first_two (a n : Nat) :
    a ^ (n + 1) + (n + 1) * a ^ n ≤ (a + 1) ^ (n + 1) := by
  induction n with
  | zero => simp
  | succ n ih =>
      have scaled := Nat.mul_le_mul_left (a + 1) ih
      simp only [pow_succ] at scaled ⊢
      nlinarith [Nat.zero_le (a ^ n)]

/-- One witness in a nonempty pool makes a full-size block of independent
    draws fail with probability at most one half. -/
theorem one_witness_block_half (population : Nat)
    (positive : 0 < population) :
    2 * (population - 1) ^ population ≤ population ^ population := by
  cases population with
  | zero => omega
  | succ a =>
      change 2 * a ^ (a + 1) ≤ (a + 1) ^ (a + 1)
      have firstTwo := power_first_two a a
      rw [pow_succ] at firstTwo ⊢
      nlinarith [Nat.zero_le (a ^ a)]

/-- One admitted candidate is enough for a fully quantified 128-bit
    exhaustion guarantee on the uniform product source. The resulting
    128 * population work bound may be too large for a practical generator. -/
theorem one_witness_exhaustion_128 {A : Type} [Fintype A] [DecidableEq A]
    (admitted : Finset A) (witness : admitted.Nonempty) :
    Fintype.card (AllInvalid admitted (128 * Fintype.card A)) * 2 ^ 128 ≤
      Fintype.card (Fin (128 * Fintype.card A) → A) := by
  let population := Fintype.card A
  let rejected := population - admitted.card
  have atLeastOne : 0 < admitted.card := Finset.card_pos.mpr witness
  have atMostPopulation : admitted.card ≤ population := by
    exact Finset.card_le_card (Finset.subset_univ admitted)
  have positive : 0 < population := by omega
  have rejectedBound : rejected ≤ population - 1 := by omega
  have powers : rejected ^ population ≤ (population - 1) ^ population :=
    Nat.pow_le_pow_left rejectedBound population
  have half : 2 * rejected ^ population ≤ population ^ population :=
    (Nat.mul_le_mul_left 2 powers).trans
      (one_witness_block_half population positive)
  have repeated := Nat.pow_le_pow_left half 128
  rw [all_invalid_card, Fintype.card_fun, Fintype.card_fin]
  have expandLeft : (2 * rejected ^ population) ^ 128 =
      2 ^ 128 * rejected ^ (population * 128) := by
    rw [mul_pow, pow_mul]
  have expandRight : (population ^ population) ^ 128 =
      population ^ (population * 128) := by rw [pow_mul]
  rw [expandLeft, expandRight] at repeated
  dsimp [rejected] at repeated
  change (population - admitted.card) ^ (128 * population) * 2 ^ 128 ≤
    population ^ (128 * population)
  calc
    _ = 2 ^ 128 * (population - admitted.card) ^ (population * 128) := by
      rw [Nat.mul_comm 128 population]
      exact Nat.mul_comm _ _
    _ ≤ population ^ (population * 128) := repeated
    _ = population ^ (128 * population) := by congr 1; omega

end Cryptopals.FiniteOneWitnessBudget61
