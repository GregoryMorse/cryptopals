import LllTraceVerification62
import LllWorkBound62

set_option autoImplicit false

/-! The source computes its own complete decision trace by the same
well-founded loop. Every input-derived trace accepts and replays to the
actual total reducer. No externally supplied successful schedule is a
premise of these endpoints. Optional trace serialization is separate
from the earlier default-untraced program's bit-work model. -/
namespace Cryptopals.LllComputedTrace62

open LllReductionState62 LllIteration62 LllTermination62 LllCompleteReduction62
open LllStateInitialization62 LllStateReplay62

def records {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (_upper : index ≤ m) : List (LllIterationTrace62.Round m) :=
  if active : index < m then
    let next := iteration state index lower active
    let bounds := iteration_index_bounds state index lower active
    LllIterationTrace62.computed state ⟨index, active⟩ ::
      records next.1 (iteration_preserves_valid state valid index lower active) next.2 bounds.1 bounds.2
  else []
termination_by measure state index
decreasing_by exact iteration_measure_decreases state valid index lower active

theorem records_check {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m) :
    LllTraceVerification62.check state index (records state valid index lower upper) =
      some ((finish state valid index lower upper).state, (finish state valid index lower upper).iterations) := by
  induction state, valid, index, lower, upper using records.induct with
  | case1 state valid index lower upper active next bounds ih =>
    rw [records]
    simp only [dite_eq_left active, LllTraceVerification62.check]
    have selfIndex : (LllIterationTrace62.computed state ⟨index, active⟩).row.val = index := rfl
    simp only [selfIndex, ite_true]
    rw [LllIterationTrace62.check_computed state ⟨index, active⟩ lower]
    dsimp only
    rw [ih]
    simp only [Option.map_some]
    conv_rhs => rw [finish]; simp only [dite_eq_left active]
  | case2 state valid index lower upper inactive =>
    rw [records, finish]
    simp only [dite_eq_right inactive, LllTraceVerification62.check, Nat.le_of_not_lt inactive, ite_true]

theorem records_length {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m) :
    (records state valid index lower upper).length = (finish state valid index lower upper).iterations :=
  (LllTraceVerification62.check_sound state index _ _ (records_check state valid index lower upper)).2.1.symm

theorem records_replay {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m) :
    replay state (LllTraceVerification62.instructions (records state valid index lower upper)) =
      (finish state valid index lower upper).state :=
  LllTraceVerification62.accepted_replay state index _ _ (records_check state valid index lower upper)

theorem records_admissible {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m) :
    ∀ instruction ∈ LllTraceVerification62.instructions (records state valid index lower upper), Admissible instruction :=
  (LllTraceVerification62.check_sound state index _ _ (records_check state valid index lower upper)).2.2.2.1

theorem records_instruction_bound {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m) :
    (LllTraceVerification62.instructions (records state valid index lower upper)).length ≤
      m * (finish state valid index lower upper).iterations :=
  LllTraceVerification62.accepted_instruction_bound state index _ _ (records_check state valid index lower upper)

def sourceRecords {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) : List (LllIterationTrace62.Round m) :=
  if nonempty : 1 ≤ m then records (initialState basis) (initialized_valid basis independent) 1 le_rfl nonempty else []

def sourceIndex (rows : Nat) : Nat := if 1 ≤ rows then 1 else 0

theorem source_check {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    LllTraceVerification62.check (initialState basis) (sourceIndex m) (sourceRecords basis independent) =
      some ((reduceIndependent basis independent).state, (reduceIndependent basis independent).iterations) := by
  by_cases nonempty : 1 ≤ m
  · simpa only [sourceRecords, sourceIndex, reduceIndependent, nonempty, dite_true, ite_true] using
      records_check (initialState basis) (initialized_valid basis independent) 1 le_rfl nonempty
  · have ended : m ≤ 0 := by omega
    simp only [sourceRecords, sourceIndex, reduceIndependent, nonempty, dite_false, ite_false,
      LllTraceVerification62.check, ended, ite_true]

theorem source_length {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    (sourceRecords basis independent).length = (reduceIndependent basis independent).iterations :=
  (LllTraceVerification62.check_sound _ _ _ _ (source_check basis independent)).2.1.symm

theorem source_replay {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    replay (initialState basis) (LllTraceVerification62.instructions (sourceRecords basis independent)) =
      (reduceIndependent basis independent).state :=
  LllTraceVerification62.accepted_replay _ _ _ _ (source_check basis independent)

theorem source_integer_replay {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    IntegerLatticeRowOperations.replay basis
      ((LllTraceVerification62.instructions (sourceRecords basis independent)).map integerInstruction) =
      (reduceIndependent basis independent).state.basis := by
  change IntegerLatticeRowOperations.replay (initialState basis).basis _ = _
  rw [← replay_basis (initialState basis), source_replay]

theorem source_admissible {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    ∀ instruction ∈ LllTraceVerification62.instructions (sourceRecords basis independent), Admissible instruction :=
  (LllTraceVerification62.check_sound _ _ _ _ (source_check basis independent)).2.2.2.1

theorem source_instruction_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    (LllTraceVerification62.instructions (sourceRecords basis independent)).length ≤
      m * (reduceIndependent basis independent).iterations :=
  LllTraceVerification62.accepted_instruction_bound _ _ _ _ (source_check basis independent)

end Cryptopals.LllComputedTrace62
