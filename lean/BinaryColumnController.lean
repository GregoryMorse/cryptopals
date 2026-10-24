import BinaryPivotSearch

set_option autoImplicit false
set_option maxRecDepth 10000

/-! A finite source-shaped column controller for binary elimination. The
pivot count is the length of the computed pivot list. A total matrix width
and a separately requested column budget allow an affine right-hand-side
column to be retained without choosing it as a pivot. -/
namespace Cryptopals.BinaryColumnController

open Cryptopals.GCM64RrefNullspace
open Cryptopals.BinaryPivotSearch
open Cryptopals.BinaryRowSpan

structure State (rows columns : Nat) where
  matrix : Fin rows → Fin columns → ZMod 2
  pivots : List (Fin columns)
  operations : List (RowOperation rows)

def State.rank {rows columns : Nat} (state : State rows columns) : Nat := state.pivots.length

def initial {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2) : State rows columns :=
  ⟨matrix, [], []⟩

def step {rows columns : Nat} (state : State rows columns) (column : Fin columns) : State rows columns :=
  if room : state.rank < rows then
    let pivot : Fin rows := ⟨state.rank, room⟩
    match first state.matrix column state.rank with
    | none => state
    | some _ =>
        ⟨stage state.matrix pivot column, state.pivots ++ [column],
          state.operations ++ stageTrace state.matrix pivot column⟩
  else state

def run {rows columns : Nat} (state : State rows columns) (next : Nat) : Nat → State rows columns
  | 0 => state
  | fuel + 1 =>
      if inside : next < columns then
        if state.rank < rows then run (step state ⟨next, inside⟩) (next + 1) fuel
        else state
      else state

def reduce {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (pivotable : Nat) : State rows columns := run (initial matrix) 0 pivotable

theorem initial_rank {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2) :
    (initial matrix).rank = 0 := rfl

theorem operations_append {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (before after : List (RowOperation rows)) :
    applyOperations matrix (before ++ after) =
      applyOperations (applyOperations matrix before) after := by
  induction before generalizing matrix with
  | nil => rfl
  | cons operation rest ih => exact ih (applyOperation matrix operation)

theorem step_full {rows columns : Nat} (state : State rows columns)
    (column : Fin columns) (full : rows ≤ state.rank) : step state column = state := by
  rw [step, dite_eq_right (by omega)]

theorem step_absent {rows columns : Nat} (state : State rows columns)
    (column : Fin columns) (absent : first state.matrix column state.rank = none) :
    step state column = state := by
  unfold step
  split
  · rw [absent]
  · rfl

theorem step_found {rows columns : Nat} (state : State rows columns)
    (column : Fin columns) (room : state.rank < rows) (selected : Fin rows)
    (found : first state.matrix column state.rank = some selected) :
    step state column =
      ⟨stage state.matrix ⟨state.rank, room⟩ column, state.pivots ++ [column],
        state.operations ++ stageTrace state.matrix ⟨state.rank, room⟩ column⟩ := by
  rw [step, dite_eq_left room, found]

theorem step_rank_bounds {rows columns : Nat} (state : State rows columns)
    (column : Fin columns) :
    state.rank ≤ (step state column).rank ∧ (step state column).rank ≤ state.rank + 1 := by
  unfold step
  split
  · split
    · exact ⟨le_rfl, Nat.le_succ _⟩
    · simp only [State.rank, List.length_append, List.length_singleton]
      omega
  · exact ⟨le_rfl, Nat.le_succ _⟩

theorem step_rank_le_rows {rows columns : Nat} (state : State rows columns)
    (column : Fin columns) (bounded : state.rank ≤ rows) : (step state column).rank ≤ rows := by
  by_cases room : state.rank < rows
  · exact (step_rank_bounds state column).2.trans (by omega)
  · rw [step_full state column (by omega)]
    exact bounded

theorem step_executes {rows columns : Nat} (source : Fin rows → Fin columns → ZMod 2)
    (state : State rows columns) (column : Fin columns)
    (executed : state.matrix = applyOperations source state.operations) :
    (step state column).matrix = applyOperations source (step state column).operations := by
  unfold step
  split
  · split
    · exact executed
    · dsimp only []
      rw [operations_append, ← executed, stage_trace_exec]
  · exact executed

theorem step_operation_bound {rows columns : Nat} (state : State rows columns)
    (column : Fin columns) :
    (step state column).operations.length ≤ state.operations.length + (rows + 1) := by
  unfold step
  split
  · split
    · dsimp only []
      omega
    · dsimp only []
      rw [List.length_append]
      exact Nat.add_le_add_left (stage_work_bound state.matrix _ column) _
  · omega

theorem run_full {rows columns : Nat} (state : State rows columns)
    (next fuel : Nat) (full : rows ≤ state.rank) : run state next fuel = state := by
  cases fuel with
  | zero => rfl
  | succ fuel =>
      unfold run
      split
      · rw [ite_eq_right (by omega)]
      · rfl

theorem run_exhausted {rows columns : Nat} (state : State rows columns)
    (next fuel : Nat) (exhausted : columns ≤ next) : run state next fuel = state := by
  cases fuel with
  | zero => rfl
  | succ fuel => rw [run, dite_eq_right (by omega)]

theorem run_executes {rows columns : Nat} (source : Fin rows → Fin columns → ZMod 2)
    (state : State rows columns) (next fuel : Nat)
    (executed : state.matrix = applyOperations source state.operations) :
    (run state next fuel).matrix = applyOperations source (run state next fuel).operations := by
  induction fuel generalizing state next with
  | zero => exact executed
  | succ fuel ih =>
      rw [run]
      split
      · split
        · exact ih _ _ (step_executes source state _ executed)
        · exact executed
      · exact executed

theorem run_rank_le_rows {rows columns : Nat} (state : State rows columns) (next fuel : Nat)
    (bounded : state.rank ≤ rows) : (run state next fuel).rank ≤ rows := by
  induction fuel generalizing state next with
  | zero => exact bounded
  | succ fuel ih =>
      rw [run]
      split
      · split
        · exact ih _ _ (step_rank_le_rows state _ bounded)
        · exact bounded
      · exact bounded

theorem run_rank_bounds {rows columns : Nat} (state : State rows columns) (next fuel : Nat) :
    state.rank ≤ (run state next fuel).rank ∧ (run state next fuel).rank ≤ state.rank + fuel := by
  induction fuel generalizing state next with
  | zero =>
      change state.rank ≤ state.rank ∧ state.rank ≤ state.rank + 0
      omega
  | succ fuel ih =>
      rw [run]
      split
      · split
        · have before := step_rank_bounds state (⟨next, by assumption⟩ : Fin columns)
          have after := ih (step state (⟨next, by assumption⟩ : Fin columns)) (next + 1)
          constructor <;> omega
        · exact ⟨le_rfl, by omega⟩
      · exact ⟨le_rfl, by omega⟩

theorem run_operation_bound {rows columns : Nat} (state : State rows columns) (next fuel : Nat) :
    (run state next fuel).operations.length ≤ state.operations.length + fuel * (rows + 1) := by
  induction fuel generalizing state next with
  | zero => simp only [run, Nat.zero_mul, Nat.add_zero, le_refl]
  | succ fuel ih =>
      rw [run]
      split
      · split
        · have before := step_operation_bound state (⟨next, by assumption⟩ : Fin columns)
          have after := ih (step state (⟨next, by assumption⟩ : Fin columns)) (next + 1)
          rw [Nat.succ_mul]
          omega
        · omega
      · omega

theorem reduce_executes {rows columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2) (pivotable : Nat) :
    (reduce source pivotable).matrix =
      applyOperations source (reduce source pivotable).operations :=
  run_executes source (initial source) 0 pivotable rfl

theorem reduce_preserves_span {rows columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2) (pivotable : Nat) :
    rowSpan (reduce source pivotable).matrix = rowSpan source := by
  rw [reduce_executes]
  exact operations_preserve_span source _

theorem reduce_preserves_kernel {rows columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2) (pivotable : Nat) :
    LinearMap.ker (rowMap (reduce source pivotable).matrix) = LinearMap.ker (rowMap source) := by
  rw [reduce_executes]
  exact applyOperations_preserves_kernel source _

theorem reduce_provenance {rows columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2) (pivotable : Nat) :
    (reduce source pivotable).matrix =
      Cryptopals.GCM64RowProvenanceCertificate.combinedRows source
        (applyOperations (identityCoefficients rows) (reduce source pivotable).operations) := by
  rw [reduce_executes]
  exact computed_provenance source _

theorem reduce_operation_bound {rows columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2) (pivotable : Nat) :
    (reduce source pivotable).operations.length ≤ pivotable * (rows + 1) := by
  simpa only [reduce, initial, List.length_nil, Nat.zero_add] using
    run_operation_bound (initial source) 0 pivotable

end Cryptopals.BinaryColumnController
