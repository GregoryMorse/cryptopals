import LllUniformWorkUnits62

set_option autoImplicit false

/-! Source descending-loop cost: rounding, the zero-multiplier branch,
integer row arithmetic, every lower coefficient and the pivot, including
integer coercions and indexed-data administration. -/
namespace Cryptopals.LllDescendingWork62

open LllReductionState62 LllSizeReduction62 LllDescendingReduction62 LllPartialReduction62
open LllRawPairBounds62 LllCanonicalArithmetic62 LllScalarWork62 LllExpressionCallWork62
open LllReductionExpressionBounds62 LllReachedExpressionBounds62 LllConstructionCharges62
open LllUniformWorkUnits62 LllInitializationCharges62 LllExecutionBounds62 LllStateInitialization62
open LllSourceArithmeticBounds62 LllRoundingBounds62
open scoped BigOperators

def singleCost {m n : Nat} (state : State m n) (row previous : Fin m) (bits : Nat) : Nat :=
  let multiple := nearest (state.mu row previous)
  roundingCost (canonical (state.mu row previous)) + integerCharge multiple 0 + administrativeUnit m n bits +
    if multiple = 0 then 1 else
      (∑ column, integerRowWork (state.basis row column) (state.basis previous column) multiple) +
      (∑ column : Fin previous.val,
        (callsCost (sizeCalls (state.mu row ⟨column.val, lt_trans column.isLt previous.isLt⟩)
          (state.mu previous ⟨column.val, lt_trans column.isLt previous.isLt⟩) (multiple : Rat)) + integerConstructor multiple)) +
      max (subCost (canonical (state.mu row previous)) (canonical (multiple : Rat)))
        (pythonSubCost (canonical (state.mu row previous)) (canonical (multiple : Rat))) + integerConstructor multiple +
      (n + previous.val + 2) * administrativeUnit m n bits + 1

def singleBudget (rows columns bits : Nat) : Nat :=
  (columns + 3 * rows + 4) * unit bits + (columns + rows + 3) * administrativeUnit rows columns bits + 1

def cost {m n : Nat} (state : State m n) (row : Fin m) (count : Nat) (bounded : count ≤ row.val) (bits : Nat) : Nat :=
  match count with
  | 0 => 1
  | previous + 1 => singleCost state row ⟨previous, by omega⟩ bits +
      cost (reduceNearest state row ⟨previous, by omega⟩) row previous (by omega) bits
termination_by structural count

theorem skipped_zero_state {m n : Nat} (state : State m n) (row previous : Fin m)
    (zero : nearest (state.mu row previous) = 0) : reduceNearest state row previous = state := by
  unfold reduceNearest
  rw [zero]
  exact zero_reduction state row previous

theorem single_cost_bound {m n : Nat} (state : State m n) (row previous : Fin m) (before : previous < row)
    (bits : Nat) (fields : FieldsBound state bits)
    (coordinates : ∀ i j, |state.basis i j| ≤ (2 : Int) ^ bits)
    (multipleBound : |nearest (state.mu row previous)| ≤ (2 : Int) ^ bits) :
    singleCost state row previous bits ≤ singleBudget m n bits := by
  let multiple := nearest (state.mu row previous)
  have multipleHeight := integer_pair_height multiple bits multipleBound
  have constructor := le_trans (integer_constructor_bound multiple bits multipleBound) (constructor_le_unit bits)
  have round := le_trans (rounding_cost_bound _ bits (fields.1 row previous before) (denominator_positive _))
    (scalar_le_unit bits (bits + 1) (by omega))
  have zeroCompare := le_trans (integer_charge_bound multiple 0 bits multipleBound (by rw [abs_zero]; positivity))
    (integer_charge_le_unit bits)
  have pivot := le_trans (binary_work_bound _ _ bits (fields.1 row previous before) multipleHeight).2.1 (rounding_le_unit bits)
  have rows : (∑ column : Fin n, integerRowWork (state.basis row column) (state.basis previous column) multiple) ≤ n * unit bits := by
    calc
      _ ≤ ∑ _column : Fin n, unit bits := by
        apply Finset.sum_le_sum
        intro column _
        exact le_trans (integer_row_work_bound _ _ _ bits (coordinates row column) (coordinates previous column) multipleBound)
          (integer_row_le_unit bits)
      _ = _ := by simp
  have lower : (∑ column : Fin previous.val,
      (callsCost (sizeCalls (state.mu row ⟨column.val, lt_trans column.isLt previous.isLt⟩)
        (state.mu previous ⟨column.val, lt_trans column.isLt previous.isLt⟩) (multiple : Rat)) + integerConstructor multiple)) ≤
      previous.val * (3 * unit bits) := by
    calc
      _ ≤ ∑ _column : Fin previous.val, 3 * unit bits := by
        apply Finset.sum_le_sum
        intro column _
        have left : (⟨column.val, lt_trans column.isLt previous.isLt⟩ : Fin m) < previous := column.isLt
        have cells := le_trans (size_work_bound _ _ _ bits (fields.1 row _ (lt_trans left before))
          (fields.1 previous _ left) multipleHeight) (size_cell_le_unit bits)
        omega
      _ = _ := by simp
  have lowerCount := Nat.mul_le_mul_right (3 * unit bits) (Nat.le_of_lt previous.isLt)
  have moves := Nat.mul_le_mul_right (administrativeUnit m n bits) (by omega : n + previous.val + 2 ≤ n + m + 2)
  unfold singleCost singleBudget
  dsimp only
  split <;> nlinarith

theorem cost_bound {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bounded : count ≤ row.val) (bits bound : Nat)
    (frontiers : ∀ steps < count, ∀ previous : Fin m, previous.val + steps + 1 = count →
      singleCost (takeReductions state row count bounded steps) row previous bits ≤ bound) :
    cost state row count bounded bits ≤ count * bound + 1 := by
  induction count generalizing state with
  | zero => simp only [cost, Nat.zero_mul, Nat.zero_add]; exact le_rfl
  | succ count ih =>
    let previous : Fin m := ⟨count, by omega⟩
    have head := frontiers 0 (by omega) previous (by rfl)
    have tail := ih (reduceNearest state row previous) (by omega) (by
      intro steps stepBound earlier same
      have reached := frontiers (steps + 1) (by omega) earlier (by omega)
      exact reached)
    change singleCost state row previous bits + cost (reduceNearest state row previous) row count (by omega) bits ≤ _
    have base : takeReductions state row (count + 1) bounded 0 = state := rfl
    rw [base] at head
    rw [Nat.add_mul]
    omega

theorem reached_cost_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (state : State m n) (row : Fin m) (reached : Reached (initialState basis) 1 state row.val) :
    cost state row row.val le_rfl (sourceBits m n height) ≤
      row.val * singleBudget m n (sourceBits m n height) + 1 := by
  apply cost_bound
  intro steps smaller previous same
  have before : previous < row := by change previous.val < row.val; omega
  apply single_cost_bound _ row previous before
    (sourceBits m n height) (frontier_fields basis independent height entries state row reached steps (by omega))
  · intro i j
    exact (frontier_integer_pair_height basis independent height entries state row reached steps (by omega) i j).1
  · exact (selected_multiple_height basis independent height entries state row previous before reached steps (by omega)).1

end Cryptopals.LllDescendingWork62
