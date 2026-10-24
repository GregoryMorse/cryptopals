import LllDescendingWork62

set_option autoImplicit false

/-! Work of the actual outer branch/controller and its well-founded
completion, using the already-proved polynomial iteration count. -/
namespace Cryptopals.LllOuterWork62

open LllReductionState62 LllSizeReduction62 LllDescendingReduction62 LllPartialReduction62
open LllIteration62 LllTermination62 LllCompleteReduction62 LllExecutionBounds62
open LllSourceArithmeticBounds62 LllStateInitialization62 LllReachedExpressionBounds62
open LllExpressionCallWork62 LllScalarWork62 LllUniformWorkUnits62 LllInitializationCharges62
open LllInputHeight62

def iterationCost {m n : Nat} (state : State m n) (index : Nat)
    (_lower : 1 ≤ index) (upper : index < m) (bits : Nat) : Nat :=
  let row : Fin m := ⟨index, upper⟩
  let previous : Fin m := ⟨index - 1, by omega⟩
  let reduced := reducePrefix state row index le_rfl
  LllDescendingWork62.cost state row index le_rfl bits +
    callsCost (lovaszCalls delta (reduced.mu row previous) (reduced.norms previous) (reduced.norms row)) +
    (2 * m + n + 8) * administrativeUnit m n bits +
    if reduced.norms row ≥ (delta - reduced.mu row previous * reduced.mu row previous) * reduced.norms previous
    then 1 else swapWork reduced previous row + 31 + 1

def iterationBudget (rows columns bits : Nat) : Nat :=
  rows * LllDescendingWork62.singleBudget rows columns bits + 1 +
    (12 + 4 * rows) * unit bits + (2 * rows + columns + 8) * administrativeUnit rows columns bits + 32

def finishCost {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (_upper : index ≤ m) (bits : Nat) : Nat :=
  if active : index < m then
    let next := iteration state index lower active
    let bounds := iteration_index_bounds state index lower active
    iterationCost state index lower active bits +
      finishCost next.1 (iteration_preserves_valid state valid index lower active) next.2 bounds.1 bounds.2 bits
  else 1
termination_by measure state index
decreasing_by exact iteration_measure_decreases state valid index lower active

def reductionCost {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (bits : Nat) : Nat :=
  if nonempty : 1 ≤ m then finishCost (initialState basis) (initialized_valid basis independent) 1 le_rfl nonempty bits
  else 1

def iterationCountBudget (rows columns height : Nat) : Nat := rows - 1 + 200 * bitBudget rows columns height

theorem reached_iteration_cost {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (index : Nat) (lower : 1 ≤ index) (upper : index < m)
    (reached : Reached (initialState basis) 1 state index) :
    iterationCost state index lower upper (sourceBits m n height) ≤ iterationBudget m n (sourceBits m n height) := by
  let row : Fin m := ⟨index, upper⟩
  let previous : Fin m := ⟨index - 1, by omega⟩
  have before : previous < row := by change index - 1 < index; omega
  have descending := LllDescendingWork62.reached_cost_bound basis independent height entries state row reached
  have descendingCount := Nat.mul_le_mul_right (LllDescendingWork62.singleBudget m n (sourceBits m n height)) (Nat.le_of_lt upper)
  have lovasz := frontier_lovasz_work basis independent height entries state row previous before reached index le_rfl
  have swaps := frontier_swap_work basis independent height entries state row previous before reached index le_rfl
  have all := take_all_eq_prefix state row index le_rfl
  rw [all] at lovasz swaps
  have lovaszUnit := le_trans lovasz (lovasz_le_unit (sourceBits m n height))
  have swapUnit : (8 + 4 * m) * scalarBudget (2 * (10 * sourceBits m n height + 3) + 1) ≤
      (8 + 4 * m) * unit (sourceBits m n height) := by
    exact Nat.mul_le_mul_left _ (scalar_le_unit _ _ (by omega))
  unfold iterationCost iterationBudget
  dsimp only
  split <;> nlinarith

theorem finish_cost_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (valid : Valid state) (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m)
    (reached : Reached (initialState basis) 1 state index) :
    finishCost state valid index lower upper (sourceBits m n height) ≤
      (finish state valid index lower upper).iterations * iterationBudget m n (sourceBits m n height) + 1 := by
  revert reached
  induction state, valid, index, lower, upper using finish.induct with
  | case1 state valid index lower upper active next bounds ih =>
    intro reached
    have head := reached_iteration_cost basis independent height entries state index lower active reached
    have tail := ih (Reached.next reached lower active)
    rw [finishCost, finish]
    simp only [dite_eq_left active]
    nlinarith
  | case2 state valid index lower upper inactive =>
    intro _
    rw [finishCost, finish]
    simp only [dite_eq_right inactive, Nat.zero_mul, Nat.zero_add]
    exact le_rfl

theorem reduction_cost_by_iterations {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    reductionCost basis independent (sourceBits m n height) ≤
      (reduceIndependent basis independent).iterations * iterationBudget m n (sourceBits m n height) + 1 := by
  by_cases nonempty : 1 ≤ m
  · simpa only [reductionCost, reduceIndependent, dite_eq_left nonempty] using
      finish_cost_bound basis independent height entries (initialState basis) (initialized_valid basis independent)
        1 le_rfl nonempty Reached.initial
  · simp only [reductionCost, reduceIndependent, dite_eq_right nonempty, Nat.zero_mul, Nat.zero_add]
    exact le_rfl

theorem reduction_cost_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    reductionCost basis independent (sourceBits m n height) ≤
      iterationCountBudget m n height * iterationBudget m n (sourceBits m n height) + 1 := by
  have source := reduction_cost_by_iterations basis independent height entries
  have iterations := reduction_polynomial_iteration_bound basis independent height entries
  have multiplied := Nat.mul_le_mul_right (iterationBudget m n (sourceBits m n height)) iterations
  exact le_trans source (Nat.add_le_add_right multiplied 1)

end Cryptopals.LllOuterWork62
