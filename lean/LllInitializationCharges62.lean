import LllInitializationFoldWork62
import LllConstructionCharges62

set_option autoImplicit false

/-! Complete initialization arithmetic and constructor charges. The
administrative model charges each indexed data/loop slot at a uniform
capacity derived from the proved expression heights. This concerns the
default untraced algorithm, not arbitrary user callbacks or runtime GC. -/
namespace Cryptopals.LllInitializationCharges62

open LllReductionState62 LllStateInitialization62 LllGramSchmidtState62
open LllInitializationOperandBounds62 LllSourceArithmeticBounds62 LllConstructionCharges62
open LllRawPairBounds62 LllScalarWork62
open scoped BigOperators

def rowConstructors {m n : Nat} (basis : Fin m → Fin n → Int) (row : Fin m) : Nat :=
  ∑ column, integerConstructor (basis row column)

def rowGuards {m n : Nat} (basis : Fin m → Fin n → Int) (row : Fin m) : Nat :=
  (∑ previous : Fin row.val, guardWork ((initialState basis).norms ⟨previous.val, lt_trans previous.isLt row.isLt⟩)) +
    guardWork ((initialState basis).norms row)

def administrativeUnit (rows columns bits : Nat) : Nat := bookkeepingUnit rows columns (20 * bits + 7)

def rowWork {m n : Nat} (basis : Fin m → Fin n → Int) (row : Fin m) (bits : Nat) : Nat :=
  (row.val + 1) * (rowConstructors basis row + 31) + rowGuards basis row +
    (row.val + 1) * (8 * n + 8) * administrativeUnit m n bits

def setupSlots (rows columns : Nat) : Nat := rows * rows + rows * columns + 2 * rows + 1

def cost {m n : Nat} (basis : Fin m → Fin n → Int) (bits : Nat) : Nat :=
  LllInitializationFoldWork62.work (sourceRows basis) (empty n) + m * m * 31 +
    (∑ row, rowWork basis row bits) + setupSlots m n * administrativeUnit m n bits

def rowBudget (rows columns bits : Nat) : Nat :=
  (rows + 1) * (columns * constructorBudget bits + 31) + (rows + 1) * guardBudget bits +
    (rows + 1) * (8 * columns + 8) * administrativeUnit rows columns bits

def budget (rows columns bits : Nat) : Nat :=
  LllInitializationFoldWork62.budget rows columns bits + rows * rows * 31 +
    rows * rowBudget rows columns bits + setupSlots rows columns * administrativeUnit rows columns bits

theorem row_constructors_bound {m n : Nat} (basis : Fin m → Fin n → Int) (row : Fin m)
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    rowConstructors basis row ≤ n * constructorBudget height := by
  calc
    _ ≤ ∑ _column : Fin n, constructorBudget height := by
      apply Finset.sum_le_sum
      intro column _
      exact integer_constructor_bound _ height (entries row column)
    _ = _ := by simp

theorem row_guards_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) (row : Fin m) :
    rowGuards basis row ≤ (row.val + 1) * guardBudget (sourceBits m n height) := by
  have previous : (∑ i : Fin row.val, guardWork ((initialState basis).norms ⟨i.val, lt_trans i.isLt row.isLt⟩)) ≤
      row.val * guardBudget (sourceBits m n height) := by
    calc
      _ ≤ ∑ _i : Fin row.val, guardBudget (sourceBits m n height) := by
        apply Finset.sum_le_sum
        intro i _
        exact guard_work_bound _ _ (initial_norm_height basis independent height entries _)
      _ = _ := by simp
  have current := guard_work_bound _ _ (initial_norm_height basis independent height entries row)
  unfold rowGuards
  nlinarith

theorem row_work_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) (row : Fin m) :
    rowWork basis row (sourceBits m n height) ≤ rowBudget m n (sourceBits m n height) := by
  have constructors := row_constructors_bound basis row height entries
  have guard := row_guards_bound basis independent height entries row
  have monotone := Nat.mul_le_mul_left n (constructor_budget_mono height _ (source_height_covers_input m n height))
  have repeated := Nat.mul_le_mul (by omega : row.val + 1 ≤ m + 1)
    (by omega : rowConstructors basis row + 31 ≤ n * constructorBudget (sourceBits m n height) + 31)
  have guardCount := Nat.mul_le_mul_right (guardBudget (sourceBits m n height)) (by omega : row.val + 1 ≤ m + 1)
  have moves := Nat.mul_le_mul_right ((8 * n + 8) * administrativeUnit m n (sourceBits m n height))
    (by omega : row.val + 1 ≤ m + 1)
  unfold rowWork rowBudget
  nlinarith

theorem initialization_cost_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    cost basis (sourceBits m n height) ≤ budget m n (sourceBits m n height) := by
  have arithmetic := LllInitializationFoldWork62.initialization_work_bound basis independent height entries
  have rows : (∑ row : Fin m, rowWork basis row (sourceBits m n height)) ≤
      m * rowBudget m n (sourceBits m n height) := by
    calc
      _ ≤ ∑ _row : Fin m, rowBudget m n (sourceBits m n height) := by
        apply Finset.sum_le_sum
        intro row _
        exact row_work_bound basis independent height entries row
      _ = _ := by simp
  unfold cost budget
  omega

theorem projected_constructor_count (rows columns : Nat) :
    (∑ row : Fin rows, (row.val + 1) * columns) ≤ rows * ((rows + 1) * columns) := by
  calc
    _ ≤ ∑ _row : Fin rows, (rows + 1) * columns := by
      apply Finset.sum_le_sum
      intro row _
      exact Nat.mul_le_mul_right columns (by have := row.isLt; omega)
    _ = _ := by simp

end Cryptopals.LllInitializationCharges62
