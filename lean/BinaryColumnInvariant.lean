import BinaryColumnController

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The complete processed-column invariant, established by the computed
controller rather than supplied as an RREF postcondition. -/
namespace Cryptopals.BinaryColumnInvariant

open Cryptopals.GCM64RrefNullspace
open Cryptopals.BinaryPivotSearch
open Cryptopals.BinaryColumnController

structure Prefix {rows columns : Nat} (state : State rows columns) (visited : Nat) : Prop where
  rankBound : state.rank ≤ rows
  ordered : state.pivots.Pairwise (fun left right => left.val < right.val)
  below : ∀ column ∈ state.pivots, column.val < visited
  minor : ∀ index (inside : index < state.pivots.length) (row : Fin rows),
    state.matrix row state.pivots[index] = if row.val = index then 1 else 0
  leading : ∀ index (inside : index < state.pivots.length) (row : Fin rows),
    row.val = index → ∀ column : Fin columns, column.val < state.pivots[index].val →
      state.matrix row column = 0
  tail : ∀ row : Fin rows, state.rank ≤ row.val → ∀ column : Fin columns,
    column.val < visited → state.matrix row column = 0

theorem initial_prefix {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2) :
    Prefix (initial matrix) 0 := by
  constructor
  · simp only [initial_rank, Nat.zero_le]
  · simp [initial]
  · simp [initial]
  · intro index inside
    simp only [initial, List.length_nil] at inside
    omega
  · intro index inside
    simp only [initial, List.length_nil] at inside
    omega
  · intro row _ column before
    omega

theorem prefix_full_promote {rows columns : Nat} (state : State rows columns)
    (visited later : Nat) (valid : Prefix state visited) (full : state.rank = rows)
    (forward : visited ≤ later) : Prefix state later := by
  refine ⟨valid.rankBound, valid.ordered, ?_, valid.minor, valid.leading, ?_⟩
  · intro column member
    exact (valid.below column member).trans_le forward
  · intro row after _ _
    have := row.isLt
    omega

theorem skipped_prefix {rows columns : Nat} (state : State rows columns)
    (column : Fin columns) (valid : Prefix state column.val)
    (absent : first state.matrix column state.rank = none) :
    Prefix state (column.val + 1) := by
  refine ⟨valid.rankBound, valid.ordered, ?_, valid.minor, valid.leading, ?_⟩
  · intro previous member
    exact (valid.below previous member).trans (Nat.lt_succ_self _)
  · intro row after previous before
    by_cases old : previous.val < column.val
    · exact valid.tail row after previous old
    · have same : previous = column := Fin.ext (by omega)
      subst previous
      exact (first_none_iff state.matrix column state.rank).mp absent row after

def grown {rows columns : Nat} (state : State rows columns) (column : Fin columns)
    (room : state.rank < rows) : State rows columns :=
  ⟨stage state.matrix ⟨state.rank, room⟩ column, state.pivots ++ [column],
    state.operations ++ stageTrace state.matrix ⟨state.rank, room⟩ column⟩

theorem grown_rank {rows columns : Nat} (state : State rows columns) (column : Fin columns)
    (room : state.rank < rows) : (grown state column room).rank = state.rank + 1 := by
  simp only [grown, State.rank, List.length_append, List.length_singleton]

theorem grown_get_old {rows columns : Nat} (state : State rows columns) (column : Fin columns)
    (room : state.rank < rows) (index : Nat) (old : index < state.rank) :
    (grown state column room).pivots[index]'(by
      change index < (grown state column room).rank
      rw [grown_rank]
      omega) = state.pivots[index] := by
  exact List.getElem_append_left old

theorem grown_get_last {rows columns : Nat} (state : State rows columns) (column : Fin columns)
    (room : state.rank < rows) :
    (grown state column room).pivots[state.rank]'(by
      change state.rank < (grown state column room).rank
      rw [grown_rank]
      omega) = column := by
  simp [grown, State.rank]

theorem grown_prior_column {rows columns : Nat} (state : State rows columns)
    (column : Fin columns) (room : state.rank < rows) (valid : Prefix state column.val)
    (previous : Fin columns) (before : previous.val < column.val) (row : Fin rows) :
    (grown state column room).matrix row previous = state.matrix row previous := by
  exact stage_keeps_prior_column state.matrix ⟨state.rank, room⟩ column previous
    (fun row after => valid.tail row after previous before) row

theorem grown_prefix {rows columns : Nat} (state : State rows columns)
    (column : Fin columns) (room : state.rank < rows) (valid : Prefix state column.val)
    (selected : Fin rows) (found : first state.matrix column state.rank = some selected) :
    Prefix (grown state column room) (column.val + 1) := by
  constructor
  · rw [grown_rank]
    omega
  · change (state.pivots ++ [column]).Pairwise _
    rw [List.pairwise_append]
    refine ⟨valid.ordered, by simp, ?_⟩
    intro previous member current singleton
    have same : current = column := List.mem_singleton.mp singleton
    subst current
    exact valid.below previous member
  · intro previous member
    change previous ∈ state.pivots ++ [column] at member
    rcases List.mem_append.mp member with old | last
    · exact (valid.below previous old).trans (Nat.lt_succ_self _)
    · have same : previous = column := List.mem_singleton.mp last
      subst previous
      omega
  · intro index inside row
    by_cases old : index < state.rank
    · rw [grown_get_old state column room index old]
      have before := valid.below state.pivots[index] (List.getElem_mem old)
      rw [grown_prior_column state column room valid _ before row]
      exact valid.minor index old row
    · have bound : index < state.rank + 1 := by
        change index < (grown state column room).rank at inside
        rwa [grown_rank] at inside
      have same : index = state.rank := by omega
      subst index
      rw [grown_get_last]
      exact (stage_pivot_column state.matrix ⟨state.rank, room⟩ column selected found row).trans
        (by simp only [Fin.ext_iff])
  · intro index inside row atIndex previous before
    by_cases old : index < state.rank
    · rw [grown_get_old state column room index old] at before
      have pivotBefore := valid.below state.pivots[index] (List.getElem_mem old)
      rw [grown_prior_column state column room valid previous (before.trans pivotBefore) row]
      exact valid.leading index old row atIndex previous before
    · have bound : index < state.rank + 1 := by
        change index < (grown state column room).rank at inside
        rwa [grown_rank] at inside
      have same : index = state.rank := by omega
      simp only [same, grown_get_last] at before
      rw [grown_prior_column state column room valid previous before row]
      exact valid.tail row (by omega) previous before
  · intro row after previous before
    rw [grown_rank] at after
    by_cases old : previous.val < column.val
    · rw [grown_prior_column state column room valid previous old row]
      exact valid.tail row (by omega) previous old
    · have same : previous = column := Fin.ext (by omega)
      subst previous
      change stage state.matrix ⟨state.rank, room⟩ column row column = 0
      rw [stage_pivot_column state.matrix ⟨state.rank, room⟩ column selected found row]
      apply ite_eq_right
      intro same
      have indexEqual := congrArg Fin.val same
      change row.val = state.rank at indexEqual
      omega

theorem step_prefix {rows columns : Nat} (state : State rows columns)
    (column : Fin columns) (valid : Prefix state column.val) :
    Prefix (step state column) (column.val + 1) := by
  by_cases room : state.rank < rows
  · cases result : first state.matrix column state.rank with
    | none =>
        rw [step_absent state column result]
        exact skipped_prefix state column valid result
    | some selected =>
        rw [step_found state column room selected result]
        exact grown_prefix state column room valid selected result
  · rw [step_full state column (by omega)]
    exact prefix_full_promote state column.val (column.val + 1) valid (by
      have := valid.rankBound
      omega) (by omega)

theorem run_prefix {rows columns : Nat} (state : State rows columns) (next fuel : Nat)
    (within : next + fuel ≤ columns) (valid : Prefix state next) :
    Prefix (run state next fuel) (next + fuel) := by
  induction fuel generalizing state next with
  | zero => simpa only [run, Nat.add_zero] using valid
  | succ fuel ih =>
      have inside : next < columns := by omega
      rw [run, dite_eq_left inside]
      by_cases room : state.rank < rows
      · rw [ite_eq_left room]
        have after := ih (step state ⟨next, inside⟩) (next + 1) (by omega)
          (step_prefix state ⟨next, inside⟩ valid)
        simpa only [Nat.add_assoc, Nat.add_comm 1 fuel] using after
      · rw [ite_eq_right room]
        exact prefix_full_promote state next (next + (fuel + 1)) valid (by
          have := valid.rankBound
          omega) (by omega)

theorem reduce_prefix {rows columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2) (pivotable : Nat) (within : pivotable ≤ columns) :
    Prefix (reduce source pivotable) pivotable := by
  simpa only [reduce, Nat.zero_add] using
    run_prefix (initial source) 0 pivotable (by omega) (initial_prefix source)

theorem reduce_tail_zero {rows columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2) (pivotable : Nat) (within : pivotable ≤ columns)
    (row : Fin rows) (after : (reduce source pivotable).rank ≤ row.val)
    (column : Fin columns) (before : column.val < pivotable) :
    (reduce source pivotable).matrix row column = 0 :=
  (reduce_prefix source pivotable within).tail row after column before

theorem reduce_ordered_pivots {rows columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2) (pivotable : Nat) (within : pivotable ≤ columns) :
    (reduce source pivotable).pivots.Pairwise (fun left right => left.val < right.val) :=
  (reduce_prefix source pivotable within).ordered

end Cryptopals.BinaryColumnInvariant
