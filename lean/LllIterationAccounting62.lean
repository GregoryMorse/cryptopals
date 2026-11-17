import LllComputedTrace62

set_option autoImplicit false

/-! Recover the exact outer-iteration count from an accepted LLL
row-operation trace. Each swap counts once, and a swap above index one
requires one extra forward visit. -/
namespace Cryptopals.LllIterationAccounting62

open LllReductionState62 LllStateReplay62 LllComputedTrace62

def swapRows {m : Nat} (operations : List (Instruction m)) : List Nat :=
  operations.filterMap fun
    | .subtract _ _ _ => none
    | .exchange _ row => some row.val

def backwardCount (swaps : List Nat) : Nat :=
  (swaps.filter fun row => decide (1 < row)).length

private theorem swap_rows_append {m : Nat} (left right : List (Instruction m)) :
    swapRows (left ++ right) = swapRows left ++ swapRows right := by
  simp [swapRows, List.filterMap_append]

private theorem descending_swap_rows {m : Nat} (row : Fin m) (choices : List (LllDescendingTrace62.Decision m)) :
    swapRows (LllDescendingTrace62.instructions row choices) = [] := by
  induction choices with
  | nil => rfl
  | cons choice tail ih =>
    obtain ⟨previous, multiple⟩ := choice
    by_cases zero : multiple = 0 <;>
      simpa [LllDescendingTrace62.instructions, swapRows, zero] using ih

theorem round_swap_rows {m : Nat} (record : LllIterationTrace62.Round m) :
    swapRows (LllIterationTrace62.instructions record) =
      if record.exchanged then [record.row.val] else [] := by
  rw [LllIterationTrace62.instructions, swap_rows_append, descending_swap_rows, List.nil_append]
  cases record.exchanged <;> simp [swapRows]

theorem checked_round_next_index {m n : Nat} (state : State m n)
    (record : LllIterationTrace62.Round m) (target : State m n × Nat)
    (accepted : LllIterationTrace62.check state record = some target) :
    target.2 = if record.exchanged then max (record.row.val - 1) 1 else record.row.val + 1 := by
  obtain ⟨positive, computed, actual⟩ := LllIterationTrace62.check_sound state record target accepted
  rw [actual, LllIterationTrace62.iteration_def]
  by_cases forward : LllIterationTrace62.Forward
      (LllDescendingReduction62.reducePrefix state record.row record.row.val le_rfl) record.row
  · have label : record.exchanged = false := by
      exact (congrArg LllIterationTrace62.Round.exchanged computed).trans (by
        simp [LllIterationTrace62.computed, forward])
    simp [forward, label]
  · have label : record.exchanged = true := by
      exact (congrArg LllIterationTrace62.Round.exchanged computed).trans (by
        simp [LllIterationTrace62.computed, forward])
    simp [forward, label]

/-- The checker identifies the complete round count even though its
flattened integer instructions omit forward visits. -/
theorem accepted_iteration_count {m n : Nat} (state : State m n) (index : Nat)
    (records : List (LllIterationTrace62.Round m)) (target : State m n × Nat)
    (accepted : LllTraceVerification62.check state index records = some target) :
    let swaps := swapRows (LllTraceVerification62.instructions records)
    target.2 = m - index + swaps.length + backwardCount swaps := by
  induction records generalizing state index target with
  | nil =>
    simp only [LllTraceVerification62.check] at accepted
    split at accepted
    · rename_i ended
      have same := Option.some.inj accepted
      subst target
      simp [LllTraceVerification62.instructions, swapRows, backwardCount, Nat.sub_eq_zero_of_le ended]
    · simp at accepted
  | cons record tail ih =>
    simp only [LllTraceVerification62.check] at accepted
    split at accepted
    · rename_i sameIndex
      cases headCheck : LllIterationTrace62.check state record with
      | none => simp [headCheck] at accepted
      | some next =>
        simp only [headCheck] at accepted
        cases tailCheck : LllTraceVerification62.check next.1 next.2 tail with
        | none => simp [tailCheck] at accepted
        | some suffix =>
          simp only [tailCheck, Option.map_some] at accepted
          have same := Option.some.inj accepted
          subst target
          obtain ⟨lower, upper, _⟩ :=
            LllIterationTrace62.accepted_at_index state index record next sameIndex headCheck
          have step := checked_round_next_index state record next headCheck
          rw [sameIndex] at step
          have later := ih next.1 next.2 suffix tailCheck
          simp only [LllTraceVerification62.instructions, List.flatMap_cons, swap_rows_append, round_swap_rows]
          cases exchanged : record.exchanged with
          | false =>
            simp only [exchanged, Bool.false_eq_true, ite_false] at step ⊢
            rw [step] at later
            simp only [List.nil_append, LllTraceVerification62.instructions] at later ⊢
            omega
          | true =>
            simp only [exchanged, ite_true] at step ⊢
            rw [step] at later
            by_cases backward : 1 < index
            · have retreats : record.row.val > 1 := by omega
              simp [backwardCount, retreats, LllTraceVerification62.instructions] at later ⊢
              omega
            · have stays : ¬ 1 < record.row.val := by omega
              simp [backwardCount, stays, LllTraceVerification62.instructions] at later ⊢
              omega
    · simp at accepted

/-- The same count equation holds for the source-generated trace of the
default reducer on every independent integer basis. -/
theorem source_iteration_count {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    let swaps := swapRows (LllTraceVerification62.instructions (sourceRecords basis independent))
    (LllCompleteReduction62.reduceIndependent basis independent).iterations =
      m - 1 + swaps.length + backwardCount swaps := by
  have indexDifference : m - sourceIndex m = m - 1 := by
    unfold sourceIndex
    split <;> omega
  simpa only [indexDifference] using
    accepted_iteration_count _ _ _ _ (source_check basis independent)

end Cryptopals.LllIterationAccounting62
