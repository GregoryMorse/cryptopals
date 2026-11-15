import LllParameterControl62
import LllTermination62
import LllStateInitialization62

set_option autoImplicit false

/-! Total source-shaped LLL completion on the full admitted parameter
interval. Integer potential counts swaps and forward moves together. -/
namespace Cryptopals.LllParameterTermination62

open LllReductionState62 LllDescendingReduction62 LllAdjacentSwap62
open LllIntegerPotential62 LllStateInitialization62 LllParameterControl62
open LllTermination62 (measure swap_measure_decreases Result)

variable (parameter : Parameter)

theorem failed_swap_decreases_potential {m n : Nat} (state : State m n) (valid : Valid state)
    (left right : Fin m) (adjacent : right.val = left.val + 1)
    (failed : state.norms right <
      (parameter.value - state.mu right left * state.mu right left) * state.norms left) :
    potential (swap state left right) < potential state := by
  have ratioLess : combinedNorm state left right / state.norms left < 1 :=
    lt_trans (failed_test_combined_ratio parameter state valid left right failed) parameter.upper
  have positive := rational_potential_positive state valid
  have less : rationalPotential (swap state left right) < rationalPotential state := by
    rw [swap_potential_ratio state valid left right adjacent]
    simpa only [mul_one] using mul_lt_mul_of_pos_left ratioLess positive
  rw [← potential_cast _ (swap_preserves_valid state valid left right adjacent),
    ← potential_cast _ valid] at less
  exact_mod_cast less

theorem iteration_measure_decreases {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) :
    measure (iteration parameter state index lower upper).1 (iteration parameter state index lower upper).2 <
      measure state index := by
  dsimp only [iteration]
  split
  · have same := descending_preserves_potential state valid ⟨index, upper⟩ index le_rfl
    simp only [LllTermination62.measure, same]
    omega
  · rename_i failed
    have reducedValid := prefix_preserves_valid state valid ⟨index, upper⟩ index le_rfl
    have failedLt := lt_of_not_ge failed
    have decreased := failed_swap_decreases_potential parameter _ reducedValid
      ⟨index - 1, by omega⟩ ⟨index, upper⟩ (by simp; omega) failedLt
    have same := descending_preserves_potential state valid ⟨index, upper⟩ index le_rfl
    rw [same] at decreased
    exact swap_measure_decreases state _ index _ decreased

def finish (parameter : Parameter) {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (_upper : index ≤ m) : Result m n :=
  if active : index < m then
    let next := iteration parameter state index lower active
    let bounds := iteration_index_bounds parameter state index lower active
    let tail := finish parameter next.1 (iteration_preserves_valid parameter state valid index lower active)
      next.2 bounds.1 bounds.2
    ⟨tail.state, tail.iterations + 1⟩
  else ⟨state, 0⟩
termination_by measure state index
decreasing_by exact iteration_measure_decreases parameter state valid index lower active

inductive Execution (parameter : Parameter) {m n : Nat} : State m n → Nat → State m n → Nat → Prop where
  | done (state : State m n) (index : Nat) (ended : m ≤ index) : Execution parameter state index state 0
  | step (state : State m n) (index : Nat) (lower : 1 ≤ index) (upper : index < m)
      (finalState : State m n) (steps : Nat)
      (tail : Execution parameter (iteration parameter state index lower upper).1
        (iteration parameter state index lower upper).2 finalState steps) :
      Execution parameter state index finalState (steps + 1)

theorem finish_execution {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m) :
    Execution parameter state index (finish parameter state valid index lower upper).state
      (finish parameter state valid index lower upper).iterations := by
  induction state, valid, index, lower, upper using finish.induct parameter with
  | case1 state valid index lower upper active next bounds ih =>
    rw [finish]
    simp only [dite_eq_left active]
    exact Execution.step state index lower active _ _ ih
  | case2 state valid index lower upper inactive =>
    rw [finish]
    simp only [dite_eq_right inactive]
    exact Execution.done state index (Nat.le_of_not_lt inactive)

theorem execution_preserves_valid {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution parameter state index finalState steps) : Valid state → Valid finalState := by
  induction execution with
  | done => exact id
  | step state index lower upper finalState steps tail ih =>
    intro valid
    exact ih (iteration_preserves_valid parameter state valid index lower upper)

theorem execution_preserves_lattice {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution parameter state index finalState steps) :
    IntegerLatticeRowOperations.lattice finalState.basis =
      IntegerLatticeRowOperations.lattice state.basis := by
  induction execution with
  | done => rfl
  | step state index lower upper finalState steps tail ih =>
    exact ih.trans (iteration_preserves_lattice parameter state index lower upper)

theorem execution_returns_reduced {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution parameter state index finalState steps) :
    ReducedBefore parameter state index → LllParameterControl62.IsReduced parameter finalState := by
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
    exact ih (iteration_preserves_prefix parameter state index lower upper processed)

theorem execution_iteration_bound {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution parameter state index finalState steps) : Valid state → steps ≤ measure state index := by
  induction execution with
  | done => intro _; exact Nat.zero_le _
  | step state index lower upper finalState steps tail ih =>
    intro valid
    have bound := ih (iteration_preserves_valid parameter state valid index lower upper)
    have decrease := iteration_measure_decreases parameter state valid index lower upper
    omega

theorem finish_correct {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m) (processed : ReducedBefore parameter state index) :
    Valid (finish parameter state valid index lower upper).state ∧
      LllParameterControl62.IsReduced parameter (finish parameter state valid index lower upper).state ∧
      IntegerLatticeRowOperations.lattice (finish parameter state valid index lower upper).state.basis =
        IntegerLatticeRowOperations.lattice state.basis ∧
      (finish parameter state valid index lower upper).iterations ≤ measure state index := by
  have execution := finish_execution parameter state valid index lower upper
  exact ⟨execution_preserves_valid parameter execution valid, execution_returns_reduced parameter execution processed,
    execution_preserves_lattice parameter execution, execution_iteration_bound parameter execution valid⟩

theorem complete_run_exists {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m) (processed : ReducedBefore parameter state index) :
    ∃ finalState steps, Execution parameter state index finalState steps ∧ Valid finalState ∧
      LllParameterControl62.IsReduced parameter finalState ∧ steps ≤ measure state index := by
  have result := finish_correct parameter state valid index lower upper processed
  exact ⟨_, _, finish_execution parameter state valid index lower upper, result.1, result.2.1, result.2.2.2⟩

def reduceIndependent (parameter : Parameter) {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) : Result m n :=
  let start := initialState basis
  if nonempty : 1 ≤ m then finish parameter start (initialized_valid basis independent) 1 le_rfl nonempty
  else ⟨start, 0⟩

theorem reduction_correct {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    Valid (reduceIndependent parameter basis independent).state ∧
      LllParameterControl62.IsReduced parameter (reduceIndependent parameter basis independent).state ∧
      IntegerLatticeRowOperations.lattice (reduceIndependent parameter basis independent).state.basis =
        IntegerLatticeRowOperations.lattice basis ∧
      (reduceIndependent parameter basis independent).iterations ≤ measure (initialState basis) 1 := by
  dsimp only [reduceIndependent]
  split
  · rename_i nonempty
    exact finish_correct parameter (initialState basis) (initialized_valid basis independent)
      1 le_rfl nonempty (initial_prefix parameter _)
  · rename_i empty
    refine ⟨initialized_valid basis independent, ?_, rfl, Nat.zero_le _⟩
    constructor
    · intro row
      have := row.isLt
      omega
    · intro row
      have := row.isLt
      omega

theorem reduction_preserves_independence {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    LinearIndependent Rat (fun row => rationalize ((reduceIndependent parameter basis independent).state.basis row)) := by
  exact rational_basis_independent _ (reduction_correct parameter basis independent).1

theorem reduction_preserves_lattice {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    IntegerLatticeRowOperations.lattice (reduceIndependent parameter basis independent).state.basis =
      IntegerLatticeRowOperations.lattice basis := by
  exact (reduction_correct parameter basis independent).2.2.1

theorem reduction_returns_reduced {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    LllParameterControl62.IsReduced parameter (reduceIndependent parameter basis independent).state := by
  exact (reduction_correct parameter basis independent).2.1

theorem reduction_iteration_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    (reduceIndependent parameter basis independent).iterations ≤
      (LllIntegerPotential62.integerPotential (initialState basis)).toNat * (m + 1) + (m - 1) := by
  exact (reduction_correct parameter basis independent).2.2.2

theorem nonempty_source_execution {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (nonempty : 1 ≤ m) :
    Execution parameter (initialState basis) 1 (reduceIndependent parameter basis independent).state
      (reduceIndependent parameter basis independent).iterations := by
  simpa only [reduceIndependent, dite_eq_left nonempty] using
    finish_execution parameter (initialState basis) (initialized_valid basis independent) 1 le_rfl nonempty

end Cryptopals.LllParameterTermination62
