import LllStateReplay62

set_option autoImplicit false

/-! Complete descending decisions, including zero skips. The independent
finite checker enforces every visited index and nearest integer. Its
accepted list is exactly the computed source list, not an admissible
sequence of arbitrary lattice-preserving instructions. -/
namespace Cryptopals.LllDescendingTrace62

open LllReductionState62 LllSizeReduction62 LllDescendingReduction62
open LllStateReplay62

abbrev Decision (m : Nat) := Fin m × Int

def decisions {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) : List (Decision m) :=
  match count with
  | 0 => []
  | previous + 1 =>
    let index : Fin m := ⟨previous, by omega⟩
    (index, nearest (state.mu row index)) ::
      decisions (reduceNearest state row index) row previous (by omega)

def check {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (choices : List (Decision m)) : Option (State m n) :=
  match count, choices with
  | 0, [] => some state
  | previous + 1, (index, multiple) :: tail =>
    if index.val = previous ∧ index < row ∧ multiple = nearest (state.mu row index) then
      check (reduce state row index multiple) row previous tail
    else none
  | _, _ => none

def instructions {m : Nat} (row : Fin m) (choices : List (Decision m)) : List (Instruction m) :=
  choices.filterMap fun (previous, multiple) =>
    if multiple = 0 then none else some (.subtract row previous multiple)

theorem check_computed {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) :
    check state row count (decisions state row count bound) = some (reducePrefix state row count bound) := by
  induction count generalizing state with
  | zero => rfl
  | succ previous ih =>
    simp only [decisions, check]
    have before : (⟨previous, by omega⟩ : Fin m) < row := by change previous < row.val; omega
    simp only [before, and_self, ite_true]
    exact ih (reduceNearest state row ⟨previous, by omega⟩) (by omega)

theorem check_sound {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) (choices : List (Decision m)) (finalState : State m n)
    (accepted : check state row count choices = some finalState) :
    choices = decisions state row count bound ∧ finalState = reducePrefix state row count bound := by
  induction count generalizing state choices with
  | zero =>
    cases choices with
    | nil => exact ⟨rfl, (Option.some.inj accepted).symm⟩
    | cons entry tail => simp only [check, reduceCtorEq] at accepted
  | succ previous ih =>
    cases choices with
    | nil => simp only [check, reduceCtorEq] at accepted
    | cons entry tail =>
      obtain ⟨index, multiple⟩ := entry
      simp only [check] at accepted
      split at accepted
      · rename_i guard
        let expected : Fin m := ⟨previous, lt_trans (Nat.lt_of_succ_le bound) row.isLt⟩
        have indexEq : index = expected := Fin.ext guard.1
        have multipleEq := guard.2.2
        rw [indexEq] at multipleEq accepted ⊢
        rw [multipleEq] at accepted ⊢
        have remainder := ih (reduceNearest state row ⟨previous, by omega⟩) (by omega) tail accepted
        exact ⟨by simp only [decisions, remainder.1, expected], remainder.2⟩
      · simp only [reduceCtorEq] at accepted

theorem check_iff {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) (choices : List (Decision m)) (finalState : State m n) :
    check state row count choices = some finalState ↔
      choices = decisions state row count bound ∧ finalState = reducePrefix state row count bound := by
  constructor
  · exact check_sound state row count bound choices finalState
  · rintro ⟨rfl, rfl⟩
    exact check_computed state row count bound

theorem decisions_length {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) : (decisions state row count bound).length = count := by
  induction count generalizing state with
  | zero => rfl
  | succ previous ih => simp only [decisions, List.length_cons, ih]

theorem decisions_before {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) :
    ∀ choice ∈ decisions state row count bound, choice.1 < row := by
  induction count generalizing state with
  | zero => simp only [decisions, List.not_mem_nil, false_implies, implies_true]
  | succ previous ih =>
    intro choice member
    simp only [decisions, List.mem_cons] at member
    rcases member with rfl | tail
    · change previous < row.val
      omega
    · exact ih (reduceNearest state row ⟨previous, by omega⟩) (by omega) choice tail

theorem instructions_length {m : Nat} (row : Fin m) (choices : List (Decision m)) :
    (instructions row choices).length ≤ choices.length := List.length_filterMap_le _ _

theorem instructions_admissible {m : Nat} (row : Fin m) (choices : List (Decision m))
    (before : ∀ choice ∈ choices, choice.1 < row) :
    ∀ instruction ∈ instructions row choices, Admissible instruction := by
  intro instruction member
  obtain ⟨⟨previous, multiple⟩, belongs, selected⟩ := List.mem_filterMap.mp member
  simp only at selected
  split at selected
  · simp only [reduceCtorEq] at selected
  · have same : Instruction.subtract row previous multiple = instruction := Option.some.inj selected
    subst instruction
    exact before (previous, multiple) belongs

theorem replay_instructions {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) :
    replay state (instructions row (decisions state row count bound)) = reducePrefix state row count bound := by
  induction count generalizing state with
  | zero => rfl
  | succ previous ih =>
    by_cases zero : nearest (state.mu row (⟨previous, by omega⟩ : Fin m)) = 0
    · simp only [decisions, instructions, List.filterMap_cons, zero, ite_true]
      have unchanged : reduceNearest state row (⟨previous, by omega⟩ : Fin m) = state := by
        exact (congrArg (reduce state row ⟨previous, by omega⟩) zero).trans (zero_reduction state row _)
      simpa only [reducePrefix, unchanged, instructions] using ih state (by omega)
    · simp only [decisions, instructions, List.filterMap_cons, zero, ite_false]
      change replay (reduceNearest state row ⟨previous, by omega⟩)
        (instructions row (decisions (reduceNearest state row ⟨previous, by omega⟩) row previous (by omega))) = _
      exact ih (reduceNearest state row ⟨previous, by omega⟩) (by omega)

theorem accepted_replay {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) (choices : List (Decision m)) (finalState : State m n)
    (accepted : check state row count choices = some finalState) :
    replay state (instructions row choices) = finalState := by
  obtain ⟨rfl, rfl⟩ := check_sound state row count bound choices finalState accepted
  exact replay_instructions state row count bound

theorem accepted_length {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) (choices : List (Decision m)) (finalState : State m n)
    (accepted : check state row count choices = some finalState) : choices.length = count := by
  rw [(check_sound state row count bound choices finalState accepted).1]
  exact decisions_length state row count bound

end Cryptopals.LllDescendingTrace62
