import LllCompleteReduction62

set_option autoImplicit false

/-! Quantitative swap and outer-iteration bounds for the actual 99/100
controller. The bound depends on the bit height of the initial integer
potential, not on that integer's numerical magnitude. -/
namespace Cryptopals.LllWorkBound62

open LllReductionState62 LllDescendingReduction62 LllAdjacentSwap62
open LllIteration62 LllIntegerPotential62 LllTermination62 LllCompleteReduction62

theorem hundred_swaps_halve : delta ^ 100 ≤ (1 : Rat) / 2 := by
  norm_num [delta]

theorem descending_rational_potential {m n : Nat} (state : State m n)
    (row : Fin m) (count : Nat) (bound : count ≤ row.val) :
    rationalPotential (reducePrefix state row count bound) = rationalPotential state := by
  simp only [rationalPotential, prefixNorm, (prefix_keeps_geometry state row count bound).2]

theorem failed_swap_scaled_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (adjacent : right.val = left.val + 1)
    (failed : state.norms right < (delta - state.mu right left * state.mu right left) * state.norms left) :
    rationalPotential (swap state left right) ≤ delta * rationalPotential state := by
  rw [swap_potential_ratio state valid left right adjacent]
  have less := mul_lt_mul_of_pos_left (failed_test_combined_ratio state valid left right failed)
    (rational_potential_positive state valid)
  exact le_of_lt (by simpa only [mul_comm] using less)

theorem execution_swap_accounting {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution state index finalState steps) : Valid state →
    ∃ swaps : Nat, swaps ≤ steps ∧
      rationalPotential finalState ≤ delta ^ swaps * rationalPotential state ∧
      steps ≤ m - index + 2 * swaps := by
  induction execution with
  | done state index ended =>
    intro _
    exact ⟨0, le_rfl, by simp, by simp⟩
  | step state index lower upper finalState steps tail ih =>
    intro valid
    obtain ⟨swaps, countSwaps, scaled, countSteps⟩ :=
      ih (iteration_preserves_valid state valid index lower upper)
    let row : Fin m := ⟨index, upper⟩
    let previous : Fin m := ⟨index - 1, by omega⟩
    let reduced := reducePrefix state row index le_rfl
    have reducedValid : Valid reduced := prefix_preserves_valid state valid row index le_rfl
    have same : rationalPotential reduced = rationalPotential state :=
      descending_rational_potential state row index le_rfl
    by_cases passed : reduced.norms row ≥
        (delta - reduced.mu row previous * reduced.mu row previous) * reduced.norms previous
    · have branch : iteration state index lower upper = (reduced, index + 1) := by
        simp only [iteration, row, previous, reduced, passed, ite_true]
      rw [branch] at scaled countSteps
      change rationalPotential finalState ≤ delta ^ swaps * rationalPotential reduced at scaled
      rw [same] at scaled
      exact ⟨swaps, by omega, scaled, by dsimp only at countSteps; omega⟩
    · have branch : iteration state index lower upper =
          (swap reduced previous row, max (index - 1) 1) := by
        simp only [iteration, row, previous, reduced, passed, ite_false]
      rw [branch] at scaled countSteps
      have swappedBound := failed_swap_scaled_bound reduced reducedValid previous row
        (by dsimp [row, previous]; omega) (lt_of_not_ge passed)
      refine ⟨swaps + 1, by omega, ?_, by dsimp only at countSteps; omega⟩
      calc
        rationalPotential finalState ≤ delta ^ swaps * rationalPotential (swap reduced previous row) := scaled
        _ ≤ delta ^ swaps * (delta * rationalPotential reduced) :=
          mul_le_mul_of_nonneg_left swappedBound (pow_nonneg (by norm_num [delta]) _)
        _ = delta ^ (swaps + 1) * rationalPotential state := by rw [same, pow_succ]; ring

theorem swaps_below_bit_budget (value : Rat) (swaps bits : Nat) (positive : 0 ≤ value)
    (height : value < (2 : Rat) ^ bits) (survives : 1 ≤ delta ^ swaps * value) :
    swaps < 100 * bits := by
  by_contra tooMany
  have count : 100 * bits ≤ swaps := by omega
  have decay : delta ^ swaps ≤ ((1 : Rat) / 2) ^ bits := by
    calc
      delta ^ swaps ≤ delta ^ (100 * bits) :=
        pow_le_pow_of_le_one (by norm_num [delta]) (le_of_lt delta_range.2) count
      _ = (delta ^ 100) ^ bits := pow_mul _ _ _
      _ ≤ ((1 : Rat) / 2) ^ bits := pow_le_pow_left₀ (by positivity) hundred_swaps_halve _
  have multiplied := mul_le_mul_of_nonneg_right decay positive
  have strict := mul_lt_mul_of_pos_left height (pow_pos (by norm_num : (0 : Rat) < 1 / 2) bits)
  have cancels : ((1 : Rat) / 2) ^ bits * 2 ^ bits = 1 := by rw [← mul_pow]; norm_num
  rw [cancels] at strict
  linarith

theorem execution_bit_bound {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution state index finalState steps) (valid : Valid state)
    (bits : Nat) (height : rationalPotential state < (2 : Rat) ^ bits) :
    ∃ swaps : Nat, swaps < 100 * bits ∧ steps ≤ m - index + 200 * bits := by
  obtain ⟨swaps, _, scaled, count⟩ := execution_swap_accounting execution valid
  have finalValid := execution_preserves_valid execution valid
  have finalPositive : (1 : Rat) ≤ rationalPotential finalState := by
    rw [← potential_cast _ finalValid]
    exact_mod_cast potential_positive finalState finalValid
  have bounded := swaps_below_bit_budget _ swaps bits
    (le_of_lt (rational_potential_positive state valid)) height (le_trans finalPositive scaled)
  exact ⟨swaps, bounded, by omega⟩

theorem finish_bit_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m)
    (bits : Nat) (height : rationalPotential state < (2 : Rat) ^ bits) :
    (finish state valid index lower upper).iterations ≤ m - index + 200 * bits := by
  exact (execution_bit_bound (finish_execution state valid index lower upper) valid bits height).choose_spec.2

theorem reduction_bit_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (bits : Nat) (height : rationalPotential (LllStateInitialization62.initialState basis) < (2 : Rat) ^ bits) :
    (reduceIndependent basis independent).iterations ≤ m - 1 + 200 * bits := by
  by_cases nonempty : 1 ≤ m
  · exact (execution_bit_bound (nonempty_source_execution basis independent nonempty)
      (LllStateInitialization62.initialized_valid basis independent) bits height).choose_spec.2
  · simp only [reduceIndependent, dite_eq_right nonempty]
    exact Nat.zero_le _

end Cryptopals.LllWorkBound62
