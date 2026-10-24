import LllTraceArrayBridge62
import ConcreteLll62DirectionObstruction

set_option autoImplicit false

/-! Published-input instances and the exact remaining numerical gate.
The supplied-certificate theorem consumes one executable Boolean guard,
not a supplied successful output. No literal complete schedule is asserted
to pass until its Boolean certificate is independently kernel checked. -/
namespace Cryptopals.ConcreteLll62DecisionTrace

open LllReductionState62 LllStateReplay62 LllComputedTrace62 LllTraceArrayBridge62
open ConcreteLll62ReductionState ConcreteLll62Termination
open LllStateInitialization62 LllCompleteReduction62

@[irreducible] def records := sourceRecords basis published_independent

theorem computed_check : LllTraceVerification62.check initial 1 records = some (output.state, output.iterations) := by
  rw [records, output]
  exact source_check basis published_independent

theorem computed_replay : LllStateReplay62.replay (initialState basis)
    (LllTraceVerification62.instructions (sourceRecords basis published_independent)) =
      (reduceIndependent basis published_independent).state := source_replay basis published_independent

theorem round_bound : (sourceRecords basis published_independent).length ≤ 30008221 := by
  have budget := output_iteration_budget
  rw [output] at budget
  rw [LllComputedTrace62.source_length]
  exact budget

theorem instruction_bound :
    (LllTraceVerification62.instructions (sourceRecords basis published_independent)).length ≤ 660180862 := by
  have budget := output_iteration_budget
  rw [output] at budget
  exact le_trans (source_instruction_bound basis published_independent) (Nat.mul_le_mul_left 22 budget)

theorem array_replay : LllArrayLattice62.vectors 22 22
    (LllRowReplay62.replay ConcreteLll62SourceBridge.hostBasis (sourceSteps basis published_independent)) = output.state.basis := by
  rw [← ConcreteLll62DirectionObstruction.host_array, output]
  exact source_array_replay basis published_independent

def matchesReceipt (supplied : List (LllIterationTrace62.Round 22)) : Bool :=
  (LllTraceVerification62.check initial 1 supplied).isSome &&
    decide ((LllTraceVerification62.instructions supplied).map raw = ConcreteLll62TraceGroup15.allSteps)

theorem matching_receipt_output (supplied : List (LllIterationTrace62.Round 22))
    (certified : matchesReceipt supplied = true) :
    output.state.basis = LllArrayLattice62.vectors 22 22 ConcreteLll62TraceStage154.expected := by
  obtain ⟨accepted, sameReceipt⟩ := Bool.and_eq_true_iff.mp certified
  have sameSteps := of_decide_eq_true sameReceipt
  cases checked : LllTraceVerification62.check initial 1 supplied with
  | none => simp only [checked, Option.isSome_none, Bool.false_eq_true] at accepted
  | some target =>
    have same := LllTraceVerification62.execution_unique
      (LllTraceVerification62.check_sound initial 1 supplied target checked).1 source_execution
    have initialRows : LllArrayLattice62.vectors 22 22 ConcreteLll62SourceBridge.hostBasis = initial.basis := by
      rw [← ConcreteLll62DirectionObstruction.host_array, array_vectors]
      rfl
    have actual := accepted_array_replay initial 1 supplied target ConcreteLll62SourceBridge.hostBasis
      ConcreteLll62Lattice.host_basis_well_formed initialRows checked
    have finalRows : LllRowReplay62.replay ConcreteLll62SourceBridge.hostBasis ConcreteLll62TraceGroup15.allSteps =
        ConcreteLll62TraceStage154.expected := by
      rw [← ConcreteLll62SourceBridge.receipt_input_eq_host_basis]
      exact ConcreteLll62TraceGroup15.correct
    rw [sameSteps, finalRows, same.1] at actual
    exact actual.symm

theorem matching_receipt_witness (supplied : List (LllIterationTrace62.Round 22))
    (certified : matchesReceipt supplied = true) :
    output.state.basis (1 : Fin 22) = ConcreteLll62DirectionObstruction.target := by
  rw [matching_receipt_output supplied certified]
  have row := ConcreteLll62Result.receipt_witness_row
  rw [ConcreteLll62TraceGroup15.correct] at row
  funext column
  change (ConcreteLll62TraceStage154.expected[1]!)[column.val]! = ConcreteLll62Result.witnessRow[column.val]!
  rw [row]

end Cryptopals.ConcreteLll62DecisionTrace
