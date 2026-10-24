import LllIntegerPotential62
import LllReducedPrefix62

set_option autoImplicit false

/-! Total completion of the source delta=99/100 LLL loop on independent
integer input. The natural measure also counts forward steps, so swaps
and forward moves are both covered by the same well-founded recursion. -/
namespace Cryptopals.LllTermination62

open LllReductionState62 LllDescendingReduction62 LllAdjacentSwap62
open LllIteration62 LllIntegerPotential62 LllReducedPrefix62

def measure {m n : Nat} (state : State m n) (index : Nat) : Nat :=
  potential state * (m + 1) + (m - index)

theorem swap_measure_decreases {m n : Nat} (before after : State m n)
    (oldIndex newIndex : Nat)
    (decrease : potential after < potential before) :
    measure after newIndex < measure before oldIndex := by
  have multiplied := Nat.mul_le_mul_right (m + 1) (Nat.succ_le_of_lt decrease)
  unfold measure
  have remaining : m - newIndex ≤ m := Nat.sub_le m newIndex
  nlinarith

theorem iteration_measure_decreases {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) :
    measure (iteration state index lower upper).1 (iteration state index lower upper).2 <
      measure state index := by
  dsimp only [iteration]
  split
  · have same := descending_preserves_potential state valid ⟨index, upper⟩ index le_rfl
    simp only [measure, same]
    omega
  · rename_i failed
    have reducedValid := prefix_preserves_valid state valid ⟨index, upper⟩ index le_rfl
    have failedLt := lt_of_not_ge failed
    have decreased := failed_swap_decreases_potential _ reducedValid
      ⟨index - 1, by omega⟩ ⟨index, upper⟩ (by simp; omega) failedLt
    have same := descending_preserves_potential state valid ⟨index, upper⟩ index le_rfl
    rw [same] at decreased
    exact swap_measure_decreases state _ index _ decreased

structure Result (m n : Nat) where
  state : State m n
  iterations : Nat

def finish {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (_upper : index ≤ m) : Result m n :=
  if active : index < m then
    let next := iteration state index lower active
    let bounds := iteration_index_bounds state index lower active
    let tail := finish next.1 (iteration_preserves_valid state valid index lower active)
      next.2 bounds.1 bounds.2
    ⟨tail.state, tail.iterations + 1⟩
  else ⟨state, 0⟩
termination_by measure state index
decreasing_by exact iteration_measure_decreases state valid index lower active

inductive Execution {m n : Nat} : State m n → Nat → State m n → Nat → Prop where
  | done (state : State m n) (index : Nat) (ended : m ≤ index) : Execution state index state 0
  | step (state : State m n) (index : Nat) (lower : 1 ≤ index) (upper : index < m)
      (finalState : State m n) (steps : Nat)
      (tail : Execution (iteration state index lower upper).1
        (iteration state index lower upper).2 finalState steps) :
      Execution state index finalState (steps + 1)

theorem finish_execution {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m) :
    Execution state index (finish state valid index lower upper).state
      (finish state valid index lower upper).iterations := by
  induction state, valid, index, lower, upper using finish.induct with
  | case1 state valid index lower upper active next bounds ih =>
    rw [finish]
    simp only [dite_eq_left active]
    exact Execution.step state index lower active _ _ ih
  | case2 state valid index lower upper inactive =>
    rw [finish]
    simp only [dite_eq_right inactive]
    exact Execution.done state index (Nat.le_of_not_lt inactive)

theorem execution_preserves_valid {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution state index finalState steps) : Valid state → Valid finalState := by
  induction execution with
  | done => exact id
  | step state index lower upper finalState steps tail ih =>
    intro valid
    exact ih (iteration_preserves_valid state valid index lower upper)

theorem execution_preserves_lattice {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution state index finalState steps) :
    IntegerLatticeRowOperations.lattice finalState.basis =
      IntegerLatticeRowOperations.lattice state.basis := by
  induction execution with
  | done => rfl
  | step state index lower upper finalState steps tail ih =>
    exact ih.trans (iteration_preserves_lattice state index lower upper)

theorem execution_returns_reduced {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution state index finalState steps) :
    ReducedBefore state index → IsReduced finalState := by
  induction execution with
  | done state index ended =>
    intro processed
    constructor
    · intro row column earlier
      exact processed.size row (by omega) column earlier
    · intro row positive
      exact processed.lovasz row positive (by omega)
  | step state index lower upper finalState steps tail ih =>
    intro processed
    exact ih (iteration_preserves_prefix state index lower upper processed)

theorem execution_iteration_bound {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution state index finalState steps) : Valid state → steps ≤ measure state index := by
  induction execution with
  | done => intro _; exact Nat.zero_le _
  | step state index lower upper finalState steps tail ih =>
    intro valid
    have bound := ih (iteration_preserves_valid state valid index lower upper)
    have decrease := iteration_measure_decreases state valid index lower upper
    omega

theorem finish_correct {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m) (processed : ReducedBefore state index) :
    Valid (finish state valid index lower upper).state ∧
      IsReduced (finish state valid index lower upper).state ∧
      IntegerLatticeRowOperations.lattice (finish state valid index lower upper).state.basis =
        IntegerLatticeRowOperations.lattice state.basis ∧
      (finish state valid index lower upper).iterations ≤ measure state index := by
  have execution := finish_execution state valid index lower upper
  exact ⟨execution_preserves_valid execution valid, execution_returns_reduced execution processed,
    execution_preserves_lattice execution, execution_iteration_bound execution valid⟩

theorem complete_run_exists {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m) (processed : ReducedBefore state index) :
    ∃ finalState steps, Execution state index finalState steps ∧ Valid finalState ∧
      IsReduced finalState ∧ steps ≤ measure state index := by
  have result := finish_correct state valid index lower upper processed
  exact ⟨_, _, finish_execution state valid index lower upper, result.1, result.2.1, result.2.2.2⟩

end Cryptopals.LllTermination62
