import LllParameterTermination62
import LllInputHeight62
import Mathlib.Algebra.Order.Floor.Ring
import Mathlib.Algebra.Order.Ring.Pow
import Mathlib.Data.Rat.Floor

set_option autoImplicit false

/-! Explicit parameter-sensitive halving and polynomial iteration count.
The decay rate and initial potential size are derived, not supplied. -/
namespace Cryptopals.LllParameterQuantitative62

open LllReductionState62 LllDescendingReduction62 LllAdjacentSwap62
open LllIntegerPotential62 LllStateInitialization62 LllParameterControl62
open LllParameterTermination62
open LllWorkBound62 (descending_rational_potential)

def halvingBlock (parameter : Parameter) : Nat :=
  Nat.ceil (1 / (1 - parameter.value))

variable (parameter : Parameter)

theorem value_positive : 0 < parameter.value := by
  have := parameter.lower
  linarith

theorem value_nonnegative : 0 ≤ parameter.value := le_of_lt (value_positive parameter)

theorem halving_block_length : 1 ≤ (halvingBlock parameter : Rat) * (1 - parameter.value) := by
  exact (div_le_iff₀ (sub_pos.mpr parameter.upper)).mp (Nat.le_ceil _)

theorem halving_block : parameter.value ^ (halvingBlock parameter) ≤ (1 : Rat) / 2 := by
  have positive := value_positive parameter
  have inversePositive : 0 < 1 / parameter.value := one_div_pos.mpr positive
  have bernoulli := one_add_mul_sub_le_pow
    (le_trans (by norm_num : (-1 : Rat) ≤ 0) inversePositive.le) (halvingBlock parameter)
  have growth : 1 - parameter.value ≤ 1 / parameter.value - 1 := by
    have inverse : 1 - parameter.value + 1 ≤ 1 / parameter.value :=
      (le_div_iff₀ positive).mpr (by nlinarith [sq_nonneg (1 - parameter.value)])
    linarith
  have scaled := mul_le_mul_of_nonneg_left growth (Nat.cast_nonneg (halvingBlock parameter) :
    (0 : Rat) ≤ (halvingBlock parameter : Rat))
  have length := halving_block_length parameter
  have two : (2 : Rat) ≤ (1 / parameter.value) ^ (halvingBlock parameter) := by linarith
  have reciprocal : (2 : Rat) ≤ 1 / parameter.value ^ (halvingBlock parameter) := by
    simpa only [one_div_pow] using two
  have product := (le_div_iff₀ (pow_pos positive (halvingBlock parameter))).mp reciprocal
  linarith

theorem failed_swap_scaled_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (adjacent : right.val = left.val + 1)
    (failed : state.norms right < (parameter.value - state.mu right left * state.mu right left) * state.norms left) :
    rationalPotential (swap state left right) ≤ parameter.value * rationalPotential state := by
  rw [swap_potential_ratio state valid left right adjacent]
  have less := mul_lt_mul_of_pos_left (failed_test_combined_ratio parameter state valid left right failed)
    (rational_potential_positive state valid)
  exact le_of_lt (by simpa only [mul_comm] using less)

theorem execution_swap_accounting {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution parameter state index finalState steps) : Valid state →
    ∃ swaps : Nat, swaps ≤ steps ∧
      rationalPotential finalState ≤ parameter.value ^ swaps * rationalPotential state ∧
      steps ≤ m - index + 2 * swaps := by
  induction execution with
  | done state index ended =>
    intro _
    exact ⟨0, le_rfl, by simp, by simp⟩
  | step state index lower upper finalState steps tail ih =>
    intro valid
    obtain ⟨swaps, countSwaps, scaled, countSteps⟩ :=
      ih (iteration_preserves_valid parameter state valid index lower upper)
    let row : Fin m := ⟨index, upper⟩
    let previous : Fin m := ⟨index - 1, by omega⟩
    let reduced := reducePrefix state row index le_rfl
    have reducedValid : Valid reduced := prefix_preserves_valid state valid row index le_rfl
    have same : rationalPotential reduced = rationalPotential state :=
      descending_rational_potential state row index le_rfl
    by_cases passed : reduced.norms row ≥
        (parameter.value - reduced.mu row previous * reduced.mu row previous) * reduced.norms previous
    · have branch : iteration parameter state index lower upper = (reduced, index + 1) := by
        simp only [iteration, row, previous, reduced, passed, ite_true]
      rw [branch] at scaled countSteps
      change rationalPotential finalState ≤ parameter.value ^ swaps * rationalPotential reduced at scaled
      rw [same] at scaled
      exact ⟨swaps, by omega, scaled, by dsimp only at countSteps; omega⟩
    · have branch : iteration parameter state index lower upper =
          (swap reduced previous row, max (index - 1) 1) := by
        simp only [iteration, row, previous, reduced, passed, ite_false]
      rw [branch] at scaled countSteps
      have swappedBound := failed_swap_scaled_bound parameter reduced reducedValid previous row
        (by dsimp [row, previous]; omega) (lt_of_not_ge passed)
      refine ⟨swaps + 1, by omega, ?_, by dsimp only at countSteps; omega⟩
      calc
        rationalPotential finalState ≤ parameter.value ^ swaps * rationalPotential (swap reduced previous row) := scaled
        _ ≤ parameter.value ^ swaps * (parameter.value * rationalPotential reduced) :=
          mul_le_mul_of_nonneg_left swappedBound (pow_nonneg (value_nonnegative parameter) _)
        _ = parameter.value ^ (swaps + 1) * rationalPotential state := by rw [same, pow_succ]; ring

theorem swaps_below_bit_budget (value : Rat) (swaps bits : Nat) (positive : 0 ≤ value)
    (height : value < (2 : Rat) ^ bits) (survives : 1 ≤ parameter.value ^ swaps * value) :
    swaps < (halvingBlock parameter) * bits := by
  by_contra tooMany
  have count : (halvingBlock parameter) * bits ≤ swaps := by omega
  have decay : parameter.value ^ swaps ≤ ((1 : Rat) / 2) ^ bits := by
    calc
      parameter.value ^ swaps ≤ parameter.value ^ ((halvingBlock parameter) * bits) :=
        pow_le_pow_of_le_one (value_nonnegative parameter) (le_of_lt parameter.upper) count
      _ = (parameter.value ^ (halvingBlock parameter)) ^ bits := pow_mul _ _ _
      _ ≤ ((1 : Rat) / 2) ^ bits :=
        pow_le_pow_left₀ (pow_nonneg (value_nonnegative parameter) _) (halving_block parameter) _
  have multiplied := mul_le_mul_of_nonneg_right decay positive
  have strict := mul_lt_mul_of_pos_left height (pow_pos (by norm_num : (0 : Rat) < 1 / 2) bits)
  have cancels : ((1 : Rat) / 2) ^ bits * 2 ^ bits = 1 := by rw [← mul_pow]; norm_num
  rw [cancels] at strict
  linarith

theorem execution_bit_bound {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution parameter state index finalState steps) (valid : Valid state)
    (bits : Nat) (height : rationalPotential state < (2 : Rat) ^ bits) :
    ∃ swaps : Nat, swaps < (halvingBlock parameter) * bits ∧ steps ≤ m - index + 2 * ((halvingBlock parameter) * bits) := by
  obtain ⟨swaps, _, scaled, count⟩ := execution_swap_accounting parameter execution valid
  have finalValid := execution_preserves_valid parameter execution valid
  have finalPositive : (1 : Rat) ≤ rationalPotential finalState := by
    rw [← potential_cast _ finalValid]
    exact_mod_cast potential_positive finalState finalValid
  have bounded := swaps_below_bit_budget parameter _ swaps bits
    (le_of_lt (rational_potential_positive state valid)) height (le_trans finalPositive scaled)
  exact ⟨swaps, bounded, by omega⟩

theorem finish_bit_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m)
    (bits : Nat) (height : rationalPotential state < (2 : Rat) ^ bits) :
    (finish parameter state valid index lower upper).iterations ≤ m - index + 2 * ((halvingBlock parameter) * bits) := by
  exact (execution_bit_bound parameter (finish_execution parameter state valid index lower upper) valid bits height).choose_spec.2

theorem reduction_bit_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (bits : Nat) (height : rationalPotential (LllStateInitialization62.initialState basis) < (2 : Rat) ^ bits) :
    (reduceIndependent parameter basis independent).iterations ≤ m - 1 + 2 * ((halvingBlock parameter) * bits) := by
  by_cases nonempty : 1 ≤ m
  · exact (execution_bit_bound parameter (nonempty_source_execution parameter basis independent nonempty)
      (LllStateInitialization62.initialized_valid basis independent) bits height).choose_spec.2
  · simp only [reduceIndependent, dite_eq_right nonempty]
    exact Nat.zero_le _

theorem reduction_polynomial_iteration_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    (reduceIndependent parameter basis independent).iterations ≤
      m - 1 + 2 * ((halvingBlock parameter) * LllInputHeight62.bitBudget m n height) := by
  exact reduction_bit_bound parameter basis independent _
    (LllInputHeight62.potential_bit_budget _ (initialized_valid basis independent) height entries)

end Cryptopals.LllParameterQuantitative62
