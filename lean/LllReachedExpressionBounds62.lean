import LllExpressionCallWork62
import LllSourceArithmeticBounds62

set_option autoImplicit false

/-! Expression bounds on every reached descending frontier. Only used
coefficient cells are read. The swap scalar-call sum includes its zero-norm
guard and every later-row update; array/bookkeeping costs are separate. -/
namespace Cryptopals.LllReachedExpressionBounds62

open LllReductionState62 LllRawPairBounds62 LllCanonicalArithmetic62
open LllSourceArithmeticBounds62 LllReductionExpressionBounds62 LllExpressionCallWork62
open LllAdjacentSwap62 LllExecutionRationals62 LllExecutionBounds62 LllPartialReduction62
open LllStateInitialization62 LllScalarWork62 LllMagnitudeBits62
open scoped BigOperators

def FieldsBound {m n : Nat} (state : State m n) (bits : Nat) : Prop :=
  (∀ i j, j < i → Height (canonical (state.mu i j)) bits) ∧
    ∀ i, Height (canonical (state.norms i)) bits

def swapWork {m n : Nat} (state : State m n) (left right : Fin m) : Nat :=
  callsCost (coreCalls (state.mu right left) (state.norms left) (state.norms right)) +
    callCost ⟨.compare, combinedNorm state left right, 0⟩ +
    ∑ i, if right < i then callsCost (laterCalls (state.mu right left)
      (newCoefficient state left right) (state.mu i left) (state.mu i right)) else 0

theorem frontier_fields {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val)
    (steps : Nat) (stepBound : steps ≤ row.val) :
    FieldsBound (takeReductions state row row.val le_rfl steps) (sourceBits m n height) := by
  exact ⟨fun i j before => frontier_coefficient_pair_height basis independent height entries state row reached steps stepBound i j before,
    fun i => frontier_norm_pair_height basis independent height entries state row reached steps i⟩

theorem selected_multiple_height {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row previous : Fin m) (before : previous < row)
    (reached : Reached (initialState basis) 1 state row.val) (steps : Nat) (stepBound : steps ≤ row.val) :
    Height (canonical ((LllSizeReduction62.nearest ((takeReductions state row row.val le_rfl steps).mu row previous) : Int) : Rat))
      (sourceBits m n height) := by
  have bounded := input_frontier_multipliers basis independent height entries state row previous before reached steps stepBound
  have order : multiplierBits m (normBits n height) ≤ sourceBits m n height := by
    have cover := (source_bits_cover m n height).2.1
    unfold multiplierBits
    have normPositive : 1 ≤ normBits n height := by unfold normBits; omega
    by_cases zero : m = 0
    · exact Fin.elim0 (zero ▸ row)
    · have product : 0 < normBits n height * m := Nat.mul_pos (by omega) (Nat.pos_of_ne_zero zero)
      omega
  exact height_mono _ _ _ (integer_pair_height _ _ bounded) order

theorem source_core_nodes {m n : Nat} (state : State m n) (valid : Valid state)
    (bits : Nat) (fields : FieldsBound state bits) (left right : Fin m) (before : left < right) :
    NodesBound (coreNodes (state.mu right left) (state.norms left) (state.norms right)) (10 * bits + 3) := by
  exact core_nodes_bound _ _ _ bits (fields.1 right left before) (fields.2 left) (fields.2 right)
    (ne_of_gt (combined_norm_positive state valid left right))

theorem source_later_nodes {m n : Nat} (state : State m n) (valid : Valid state)
    (bits : Nat) (fields : FieldsBound state bits) (left right later : Fin m)
    (before : left < right) (after : right < later) :
    NodesBound (laterNodes (state.mu right left) (newCoefficient state left right)
      (state.mu later left) (state.mu later right)) (10 * bits + 3) := by
  have core := core_heights _ _ _ bits (fields.1 right left before) (fields.2 left) (fields.2 right)
    (ne_of_gt (combined_norm_positive state valid left right))
  exact later_nodes_bound _ _ _ _ bits (fields.1 right left before) core.2.2.2.1
    (fields.1 later left (lt_trans before after)) (fields.1 later right after)

theorem swap_work_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (bits : Nat) (fields : FieldsBound state bits) (left right : Fin m) (before : left < right) :
    swapWork state left right ≤ (8 + 4 * m) * scalarBudget (2 * (10 * bits + 3) + 1) := by
  have core := core_work_bound _ _ _ bits (fields.1 right left before) (fields.2 left) (fields.2 right)
    (ne_of_gt (combined_norm_positive state valid left right))
  have combined := (core_heights _ _ _ bits (fields.1 right left before) (fields.2 left) (fields.2 right)
    (ne_of_gt (combined_norm_positive state valid left right))).2.2.1
  have combinedBound : Height (canonical (combinedNorm state left right)) (10 * bits + 3) :=
    height_mono _ _ _ combined (by omega)
  have zero : Height (canonical (0 : Rat)) (10 * bits + 3) :=
    integer_pair_height 0 _ (by rw [abs_zero]; positivity)
  have guard := call_cost_bound ⟨.compare, combinedNorm state left right, 0⟩ (10 * bits + 3) combinedBound zero
  have later : (∑ i : Fin m, if right < i then callsCost (laterCalls (state.mu right left)
      (newCoefficient state left right) (state.mu i left) (state.mu i right)) else 0) ≤
      m * (4 * scalarBudget (2 * (10 * bits + 3) + 1)) := by
    calc
      _ ≤ ∑ _i : Fin m, 4 * scalarBudget (2 * (10 * bits + 3) + 1) := by
        apply Finset.sum_le_sum
        intro i _
        split
        · rename_i after
          have coreBounds := core_heights _ _ _ bits (fields.1 right left before) (fields.2 left) (fields.2 right)
            (ne_of_gt (combined_norm_positive state valid left right))
          exact later_work_bound _ _ _ _ bits (fields.1 right left before) coreBounds.2.2.2.1
            (fields.1 i left (lt_trans before after)) (fields.1 i right after)
        · exact Nat.zero_le _
      _ = _ := by simp
  unfold swapWork
  nlinarith

theorem frontier_swap_work {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row previous : Fin m) (before : previous < row)
    (reached : Reached (initialState basis) 1 state row.val) (steps : Nat) (stepBound : steps ≤ row.val) :
    swapWork (takeReductions state row row.val le_rfl steps) previous row ≤
      (8 + 4 * m) * scalarBudget (2 * (10 * sourceBits m n height + 3) + 1) := by
  exact swap_work_bound _ (frontier_valid_and_norm_bound basis independent height entries state row reached steps).1
    _ (frontier_fields basis independent height entries state row reached steps stepBound) previous row before

theorem default_delta_pair : canonical LllIteration62.delta = ⟨99, 100⟩ := by
  unfold canonical LllIteration62.delta
  congr 1 <;> decide +kernel

theorem default_delta_height (rows columns height : Nat) :
    Height (canonical LllIteration62.delta) (sourceBits rows columns height) := by
  rw [default_delta_pair]
  exact (default_constants_height rows columns height).1

theorem frontier_size_cell_work {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row previous column : Fin m) (before : previous < row) (lower : column < previous)
    (reached : Reached (initialState basis) 1 state row.val) (steps : Nat) (stepBound : steps ≤ row.val) :
    let current := takeReductions state row row.val le_rfl steps
    callsCost (sizeCalls (current.mu row column) (current.mu previous column)
      ((LllSizeReduction62.nearest (current.mu row previous) : Int) : Rat)) ≤
      2 * scalarBudget (2 * (3 * sourceBits m n height + 1) + 1) := by
  have fields := frontier_fields basis independent height entries state row reached steps stepBound
  exact size_work_bound _ _ _ _ (fields.1 row column (lt_trans lower before)) (fields.1 previous column lower)
    (selected_multiple_height basis independent height entries state row previous before reached steps stepBound)

theorem frontier_lovasz_work {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row previous : Fin m) (before : previous < row)
    (reached : Reached (initialState basis) 1 state row.val) (steps : Nat) (stepBound : steps ≤ row.val) :
    let current := takeReductions state row row.val le_rfl steps
    callsCost (lovaszCalls LllIteration62.delta (current.mu row previous) (current.norms previous) (current.norms row)) ≤
      4 * scalarBudget (2 * (4 * sourceBits m n height + 1) + 1) := by
  have fields := frontier_fields basis independent height entries state row reached steps stepBound
  exact lovasz_work_bound _ _ _ _ _ (default_delta_height m n height) (fields.1 row previous before)
    (fields.2 previous) (fields.2 row)

end Cryptopals.LllReachedExpressionBounds62
