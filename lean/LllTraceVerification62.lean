import LllIterationTrace62
import LllCompleteReduction62

set_option autoImplicit false

/-! A terminating finite trace checker. It verifies the actual index,
descending decisions and Lovasz outcome of every supplied round, and
accepts only at the loop's end. Acceptance identifies the unique total
source execution, including its complete iteration count and integer
instruction replay. No validity/reducedness test substitutes for guards. -/
namespace Cryptopals.LllTraceVerification62

open LllReductionState62 LllStateReplay62 LllIteration62 LllTermination62

def check {m n : Nat} (state : State m n) (index : Nat)
    (records : List (LllIterationTrace62.Round m)) : Option (State m n × Nat) :=
  match records with
  | [] => if m ≤ index then some (state, 0) else none
  | record :: tail =>
    if record.row.val = index then
      match LllIterationTrace62.check state record with
      | none => none
      | some next => (check next.1 next.2 tail).map (fun result => (result.1, result.2 + 1))
    else none

def instructions {m : Nat} (records : List (LllIterationTrace62.Round m)) : List (Instruction m) :=
  records.flatMap LllIterationTrace62.instructions

theorem replay_append {m n : Nat} (state : State m n) (front back : List (Instruction m)) :
    replay state (front ++ back) = replay (replay state front) back := List.foldl_append

theorem check_sound {m n : Nat} (state : State m n) (index : Nat)
    (records : List (LllIterationTrace62.Round m)) (target : State m n × Nat)
    (accepted : check state index records = some target) :
    Execution state index target.1 target.2 ∧ target.2 = records.length ∧
      replay state (instructions records) = target.1 ∧
      (∀ instruction ∈ instructions records, Admissible instruction) ∧
      (instructions records).length ≤ m * records.length := by
  induction records generalizing state index target with
  | nil =>
    simp only [check] at accepted
    split at accepted
    · rename_i ended
      have same := Option.some.inj accepted
      subst target
      exact ⟨Execution.done state index ended, rfl, rfl, by simp [instructions], by simp [instructions]⟩
    · simp only [reduceCtorEq] at accepted
  | cons record tail ih =>
    simp only [check] at accepted
    split at accepted
    · rename_i sameIndex
      cases localChecked : LllIterationTrace62.check state record with
      | none => simp only [localChecked, reduceCtorEq] at accepted
      | some next =>
        simp only [localChecked] at accepted
        cases tailChecked : check next.1 next.2 tail with
        | none => simp only [tailChecked, Option.map_none, reduceCtorEq] at accepted
        | some suffix =>
          simp only [tailChecked, Option.map_some] at accepted
          have targetEq := Option.some.inj accepted
          subst target
          have rest := ih next.1 next.2 suffix tailChecked
          obtain ⟨lower, upper, actual⟩ := LllIterationTrace62.accepted_at_index state index record next sameIndex localChecked
          have executed : Execution state index suffix.1 (suffix.2 + 1) := by
            apply Execution.step state index lower upper
            simpa only [actual] using rest.1
          refine ⟨executed, by simp only [List.length_cons, rest.2.1], ?_, ?_, ?_⟩
          · simp only [instructions, List.flatMap_cons, replay_append,
              LllIterationTrace62.accepted_replay state record next localChecked]
            exact rest.2.2.1
          · intro instruction member
            simp only [instructions, List.flatMap_cons, List.mem_append] at member
            rcases member with earlierMember | laterMember
            · exact LllIterationTrace62.accepted_admissible state record next localChecked instruction earlierMember
            · exact rest.2.2.2.1 instruction laterMember
          · have localBound := LllIterationTrace62.accepted_instruction_bound state record next localChecked
            have tailBound := rest.2.2.2.2
            simp only [instructions, List.flatMap_cons, List.length_append, List.length_cons]
            change _ ≤ m * (tail.length + 1)
            simp only [instructions] at tailBound
            nlinarith
    · simp only [reduceCtorEq] at accepted

theorem execution_unique {m n : Nat} {state left right : State m n} {index leftSteps rightSteps : Nat}
    (first : Execution state index left leftSteps) (second : Execution state index right rightSteps) :
    left = right ∧ leftSteps = rightSteps := by
  induction first generalizing right rightSteps with
  | done state index ended =>
    cases second with
    | done => exact ⟨rfl, rfl⟩
    | step state index lower upper finalState steps tail => omega
  | step state index lower upper finalState steps tail ih =>
    cases second with
    | done state index ended => omega
    | step state index lower' upper' finalState' steps' tail' =>
      obtain ⟨same, count⟩ := ih tail'
      exact ⟨same, congrArg (fun value => value + 1) count⟩

theorem accepted_finish {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index ≤ m)
    (records : List (LllIterationTrace62.Round m)) (target : State m n × Nat)
    (accepted : check state index records = some target) :
    target.1 = (finish state valid index lower upper).state ∧
      target.2 = (finish state valid index lower upper).iterations :=
  execution_unique (check_sound state index records target accepted).1 (finish_execution state valid index lower upper)

theorem accepted_replay {m n : Nat} (state : State m n) (index : Nat)
    (records : List (LllIterationTrace62.Round m)) (target : State m n × Nat)
    (accepted : check state index records = some target) :
    replay state (instructions records) = target.1 := (check_sound state index records target accepted).2.2.1

theorem accepted_instruction_bound {m n : Nat} (state : State m n) (index : Nat)
    (records : List (LllIterationTrace62.Round m)) (target : State m n × Nat)
    (accepted : check state index records = some target) :
    (instructions records).length ≤ m * target.2 := by
  have result := check_sound state index records target accepted
  simpa only [result.2.1] using result.2.2.2.2

theorem unfinished_rejected {m n : Nat} (state : State m n) (index : Nat) (active : index < m) :
    check state index [] = none := by simp only [check, Nat.not_le_of_lt active, ite_false]

theorem extra_round_rejected {m n : Nat} (state : State m n) (index : Nat) (ended : m ≤ index)
    (record : LllIterationTrace62.Round m) (tail : List (LllIterationTrace62.Round m)) :
    check state index (record :: tail) = none := by
  have different : record.row.val ≠ index := by have := record.row.isLt; omega
  simp only [check, different, ite_false]

theorem accepted_unique {m n : Nat} (state : State m n) (index : Nat)
    (left right : List (LllIterationTrace62.Round m)) (first second : State m n × Nat)
    (leftAccepted : check state index left = some first) (rightAccepted : check state index right = some second) :
    first = second := by
  have same := execution_unique (check_sound state index left first leftAccepted).1
    (check_sound state index right second rightAccepted).1
  exact Prod.ext same.1 same.2

end Cryptopals.LllTraceVerification62
