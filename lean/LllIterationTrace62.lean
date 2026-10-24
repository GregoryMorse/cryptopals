import LllDescendingTrace62
import LllIteration62

set_option autoImplicit false

/-! A checked full outer round. The trace contains every descending
nearest-integer decision and the actual Lovasz outcome; a forward move
is explicit even though it emits no integer row operation. -/
namespace Cryptopals.LllIterationTrace62

open LllReductionState62 LllDescendingReduction62 LllSizeReduction62
open LllStateReplay62 LllIteration62

structure Round (m : Nat) where
  row : Fin m
  choices : List (LllDescendingTrace62.Decision m)
  exchanged : Bool

def previous {m : Nat} (row : Fin m) : Fin m := ⟨row.val - 1, by omega⟩

def Forward {m n : Nat} (state : State m n) (row : Fin m) : Prop :=
  state.norms row ≥ (delta - state.mu row (previous row) * state.mu row (previous row)) * state.norms (previous row)

instance {m n : Nat} (state : State m n) (row : Fin m) : Decidable (Forward state row) :=
  inferInstanceAs (Decidable (_ ≥ _))

def computed {m n : Nat} (state : State m n) (row : Fin m) : Round m :=
  { row := row
    choices := LllDescendingTrace62.decisions state row row.val le_rfl
    exchanged := !decide (Forward (reducePrefix state row row.val le_rfl) row) }

def check {m n : Nat} (state : State m n) (record : Round m) : Option (State m n × Nat) :=
  if 0 < record.row.val then
    match LllDescendingTrace62.check state record.row record.row.val record.choices with
    | none => none
    | some reduced =>
      if record.exchanged then
        if Forward reduced record.row then none
        else some (LllAdjacentSwap62.swap reduced (previous record.row) record.row, max (record.row.val - 1) 1)
      else
        if Forward reduced record.row then some (reduced, record.row.val + 1) else none
  else none

def instructions {m : Nat} (record : Round m) : List (Instruction m) :=
  LllDescendingTrace62.instructions record.row record.choices ++
    if record.exchanged then [.exchange (previous record.row) record.row] else []

theorem iteration_def {m n : Nat} (state : State m n) (row : Fin m) (positive : 0 < row.val) :
    iteration state row.val positive row.isLt =
      if Forward (reducePrefix state row row.val le_rfl) row then
        (reducePrefix state row row.val le_rfl, row.val + 1)
      else (LllAdjacentSwap62.swap (reducePrefix state row row.val le_rfl) (previous row) row, max (row.val - 1) 1) := rfl

theorem check_computed {m n : Nat} (state : State m n) (row : Fin m) (positive : 0 < row.val) :
    check state (computed state row) = some (iteration state row.val positive row.isLt) := by
  simp only [check, computed, positive, ite_true, LllDescendingTrace62.check_computed]
  rw [iteration_def]
  by_cases forward : Forward (reducePrefix state row row.val le_rfl) row
  · simp only [forward, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, ite_true]
  · simp only [forward, decide_false, Bool.not_false, ite_true, ite_false]

theorem check_sound {m n : Nat} (state : State m n) (record : Round m) (target : State m n × Nat)
    (accepted : check state record = some target) :
    ∃ positive : 0 < record.row.val, record = computed state record.row ∧
      target = iteration state record.row.val positive record.row.isLt := by
  have original := accepted
  obtain ⟨row, choices, exchanged⟩ := record
  simp only [check] at accepted
  split at accepted
  · rename_i positive
    cases checked : LllDescendingTrace62.check state row row.val choices with
    | none => simp only [checked, reduceCtorEq] at accepted
    | some reduced =>
      have correct := LllDescendingTrace62.check_sound state row row.val le_rfl choices reduced checked
      obtain ⟨rfl, rfl⟩ := correct
      have sameRecord : (⟨row, LllDescendingTrace62.decisions state row row.val le_rfl, exchanged⟩ : Round m) = computed state row := by
        by_cases forward : Forward (reducePrefix state row row.val le_rfl) row
        · cases exchanged <;> simp_all only [ite_true, Bool.false_eq_true, ite_false, reduceCtorEq, computed,
            decide_true, Bool.not_true]
        · cases exchanged <;> simp_all only [ite_false, Bool.false_eq_true, ite_true, reduceCtorEq, computed,
            decide_false, Bool.not_false]
      refine ⟨positive, sameRecord, ?_⟩
      rw [sameRecord] at original
      exact (Option.some.inj (original.symm.trans (check_computed state row positive)))
  · simp only [reduceCtorEq] at accepted

theorem instructions_length {m : Nat} (record : Round m) :
    (instructions record).length ≤ record.choices.length + 1 := by
  have earlierBound := LllDescendingTrace62.instructions_length record.row record.choices
  unfold instructions
  rw [List.length_append]
  split <;> simp only [List.length_singleton, List.length_nil] <;> omega

theorem computed_instruction_bound {m n : Nat} (state : State m n) (row : Fin m) :
    (instructions (computed state row)).length ≤ m := by
  apply le_trans (instructions_length (computed state row))
  simpa only [computed, LllDescendingTrace62.decisions_length] using Nat.succ_le_of_lt row.isLt

theorem computed_admissible {m n : Nat} (state : State m n) (row : Fin m) (positive : 0 < row.val) :
    ∀ instruction ∈ instructions (computed state row), Admissible instruction := by
  intro instruction member
  simp only [instructions, computed, List.mem_append] at member
  rcases member with earlierMember | suffix
  · exact LllDescendingTrace62.instructions_admissible row _
      (LllDescendingTrace62.decisions_before state row row.val le_rfl) instruction earlierMember
  · by_cases forward : Forward (reducePrefix state row row.val le_rfl) row
    · simp only [forward, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, List.not_mem_nil] at suffix
    · have same : instruction = .exchange (previous row) row := by
        simpa only [forward, decide_false, Bool.not_false, ite_true, List.mem_singleton] using suffix
      subst instruction
      change row.val = row.val - 1 + 1
      omega

theorem computed_replay {m n : Nat} (state : State m n) (row : Fin m) (positive : 0 < row.val) :
    replay state (instructions (computed state row)) = (iteration state row.val positive row.isLt).1 := by
  unfold instructions
  rw [replay, List.foldl_append]
  change replay (replay state (LllDescendingTrace62.instructions row
    (LllDescendingTrace62.decisions state row row.val le_rfl))) _ = _
  rw [LllDescendingTrace62.replay_instructions]
  rw [iteration_def]
  by_cases forward : Forward (reducePrefix state row row.val le_rfl) row
  · simp only [computed, forward, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, replay, List.foldl_nil]
    simp only [ite_true]
  · simp only [computed, forward, decide_false, Bool.not_false, ite_true, replay, List.foldl_cons, List.foldl_nil,
      applyInstruction]
    simp only [ite_false]

theorem accepted_replay {m n : Nat} (state : State m n) (record : Round m) (target : State m n × Nat)
    (accepted : check state record = some target) : replay state (instructions record) = target.1 := by
  obtain ⟨positive, same, result⟩ := check_sound state record target accepted
  rw [same, result]
  exact computed_replay state record.row positive

theorem accepted_at_index {m n : Nat} (state : State m n) (index : Nat) (record : Round m)
    (target : State m n × Nat) (sameIndex : record.row.val = index)
    (accepted : check state record = some target) :
    ∃ lower : 1 ≤ index, ∃ upper : index < m, target = iteration state index lower upper := by
  obtain ⟨positive, _, result⟩ := check_sound state record target accepted
  subst index
  exact ⟨positive, record.row.isLt, result⟩

theorem accepted_admissible {m n : Nat} (state : State m n) (record : Round m) (target : State m n × Nat)
    (accepted : check state record = some target) :
    ∀ instruction ∈ instructions record, Admissible instruction := by
  obtain ⟨positive, same, _⟩ := check_sound state record target accepted
  rw [same]
  exact computed_admissible state record.row positive

theorem accepted_instruction_bound {m n : Nat} (state : State m n) (record : Round m) (target : State m n × Nat)
    (accepted : check state record = some target) : (instructions record).length ≤ m := by
  obtain ⟨_, same, _⟩ := check_sound state record target accepted
  rw [same]
  exact computed_instruction_bound state record.row

theorem rejects_first_row {m n : Nat} (state : State m n) (record : Round m) (zero : record.row.val = 0) :
    check state record = none := by simp only [check, zero, lt_self_iff_false, ite_false]

end Cryptopals.LllIterationTrace62
