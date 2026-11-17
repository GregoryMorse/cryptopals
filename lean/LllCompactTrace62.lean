import LllIterationAccounting62
import LllTraceArrayBridge62
import LllDecompositionUnique62

set_option autoImplicit false

/-! The compact LLL receipt consists of integer row operations. Matching
the source-derived receipt gives exact validation of the final basis and
the count of outer visits, including visits that emit no operation. -/
namespace Cryptopals.LllCompactTrace62

open LllReductionState62 LllTraceArrayBridge62 LllArrayLattice62
open LllRowReplay62 (Step)
open LllIterationAccounting62 (backwardCount)
open LllCompleteReduction62 (reduceIndependent)

def swapRows (steps : List Step) : List Nat :=
  steps.filterMap fun
    | .reduce _ _ _ => none
    | .swap row => some row

def outerVisits (rank start : Nat) (steps : List Step) : Nat :=
  let swaps := swapRows steps
  rank - start + swaps.length + backwardCount swaps

theorem swap_rows_raw {m : Nat} (instructions : List (LllStateReplay62.Instruction m)) :
    swapRows (instructions.map raw) = LllIterationAccounting62.swapRows instructions := by
  induction instructions with
  | nil => rfl
  | cons instruction tail ih =>
    cases instruction with
    | subtract row previous multiple => exact ih
    | exchange left right => exact congrArg (List.cons right.val) ih

theorem accepted_raw_count {m n : Nat} (state : State m n) (start : Nat)
    (records : List (LllIterationTrace62.Round m)) (target : State m n × Nat)
    (accepted : LllTraceVerification62.check state start records = some target) :
    outerVisits m start ((LllTraceVerification62.instructions records).map raw) = target.2 := by
  unfold outerVisits
  rw [swap_rows_raw]
  exact (LllIterationAccounting62.accepted_iteration_count state start records target accepted).symm

theorem source_raw_count {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    outerVisits m 1 (sourceSteps basis independent) = (reduceIndependent basis independent).iterations := by
  unfold outerVisits sourceSteps
  rw [swap_rows_raw]
  exact (LllIterationAccounting62.source_iteration_count basis independent).symm

/-- Validate a compact receipt against the exact operations emitted by
the default source reducer, starting from the supplied integer basis. -/
def check {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (steps : List Step) :
    Option ((Fin m → Fin n → Int) × Nat) :=
  if steps = sourceSteps basis independent then
    some (vectors m n (LllRowReplay62.replay (array basis) steps), outerVisits m 1 steps)
  else none

theorem check_source {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    let result := reduceIndependent basis independent
    check basis independent (sourceSteps basis independent) = some (result.state.basis, result.iterations) := by
  simp [check, source_array_replay, source_raw_count]

theorem check_iff {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (steps : List Step)
    (output : (Fin m → Fin n → Int) × Nat) :
    let result := reduceIndependent basis independent
    check basis independent steps = some output ↔
      steps = sourceSteps basis independent ∧ output = (result.state.basis, result.iterations) := by
  by_cases canonical : steps = sourceSteps basis independent
  · subst steps
    rw [check_source]
    constructor
    · intro accepted
      exact ⟨rfl, (Option.some.inj accepted).symm⟩
    · rintro ⟨_, rfl⟩
      rfl
  · simp [check, canonical]

theorem checked_lattice_and_reducedness {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (steps : List Step)
    (output : (Fin m → Fin n → Int) × Nat) (accepted : check basis independent steps = some output) :
    IntegerLatticeRowOperations.lattice output.1 = IntegerLatticeRowOperations.lattice basis ∧
      LllReducedPrefix62.IsReduced (LllStateInitialization62.initialState output.1) := by
  obtain ⟨_, exactOutput⟩ := (check_iff basis independent steps output).mp accepted
  rw [exactOutput]
  exact ⟨(LllCompleteReduction62.reduction_correct basis independent).2.2.1,
    LllDecompositionUnique62.total_output_fresh_reduced basis independent⟩

end Cryptopals.LllCompactTrace62
