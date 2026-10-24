import BinaryColumnController

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Count pivot-search row tests and conditional sweep visits in the finite
column controller. Units are source loop visits, not measured runtime or
the cost of constructing proof-only traces. -/
namespace Cryptopals.BinaryControllerWork

open Cryptopals.BinaryColumnController

structure Counted (rows columns : Nat) where
  result : State rows columns
  visited : Nat
  searchTests : Nat
  sweepVisits : Nat

def sweepCharge {rows columns : Nat} (state : State rows columns) (column : Fin columns) : Nat :=
  match Cryptopals.BinaryPivotSearch.first state.matrix column state.rank with
  | none => 0
  | some _ => rows

theorem sweep_charge_le {rows columns : Nat} (state : State rows columns) (column : Fin columns) :
    sweepCharge state column ≤ rows := by
  unfold sweepCharge
  split
  · exact Nat.zero_le _
  · exact le_rfl

def compute {rows columns : Nat} (state : State rows columns) (next : Nat) : Nat → Counted rows columns
  | 0 => ⟨state, 0, 0, 0⟩
  | fuel + 1 =>
      if inside : next < columns then
        if state.rank < rows then
          let column : Fin columns := ⟨next, inside⟩
          let after := compute (step state column) (next + 1) fuel
          ⟨after.result, after.visited + 1,
            after.searchTests + (Cryptopals.BinaryPivotSearch.counted state.matrix column
              state.rank (List.finRange rows)).2,
            after.sweepVisits + sweepCharge state column⟩
        else ⟨state, 0, 0, 0⟩
      else ⟨state, 0, 0, 0⟩

theorem compute_refines {rows columns : Nat} (state : State rows columns) (next fuel : Nat) :
    (compute state next fuel).result = run state next fuel := by
  induction fuel generalizing state next with
  | zero => rfl
  | succ fuel ih =>
      rw [compute, run]
      by_cases inside : next < columns
      · rw [dite_eq_left inside, dite_eq_left inside]
        by_cases room : state.rank < rows
        · rw [ite_eq_left room, ite_eq_left room]
          exact ih _ _
        · rw [ite_eq_right room, ite_eq_right room]
      · rw [dite_eq_right inside, dite_eq_right inside]

theorem compute_bounds {rows columns : Nat} (state : State rows columns) (next fuel : Nat) :
    (compute state next fuel).visited ≤ fuel ∧
      (compute state next fuel).searchTests ≤ fuel * rows ∧
      (compute state next fuel).sweepVisits ≤ fuel * rows := by
  induction fuel generalizing state next with
  | zero => simp only [compute, Nat.zero_le, and_self]
  | succ fuel ih =>
      rw [compute]
      split
      · rename_i inside
        split
        · have after := ih (step state ⟨next, inside⟩) (next + 1)
          have inspected :
              (Cryptopals.BinaryPivotSearch.counted state.matrix (⟨next, inside⟩ : Fin columns)
                state.rank (List.finRange rows)).2 ≤ rows := by
            simpa only [List.length_finRange] using
              Cryptopals.BinaryPivotSearch.counted_work_bound state.matrix
                (⟨next, inside⟩ : Fin columns) state.rank (List.finRange rows)
          have swept := sweep_charge_le state (⟨next, inside⟩ : Fin columns)
          dsimp only []
          rw [Nat.succ_mul]
          constructor
          · omega
          · constructor <;> omega
        · simp only [Nat.zero_le, and_self]
      · simp only [Nat.zero_le, and_self]

theorem reduce_visit_bounds {rows columns : Nat} (source : Fin rows → Fin columns → ZMod 2)
    (pivotable : Nat) :
    (compute (initial source) 0 pivotable).visited ≤ pivotable ∧
      (compute (initial source) 0 pivotable).searchTests +
        (compute (initial source) 0 pivotable).sweepVisits ≤ 2 * pivotable * rows := by
  have bounded := compute_bounds (initial source) 0 pivotable
  constructor
  · exact bounded.1
  · rw [Nat.mul_assoc, Nat.two_mul]
    omega

end Cryptopals.BinaryControllerWork
