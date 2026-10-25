import P256MulRegisterFrame
import P256PointScheduleBounds

set_option autoImplicit false

/-! Mixed-add dataflow differs only at multiplication: its actual literal
callee preserves the right bank (P256MulRegisterFrame). Every other call
still invalidates all unproved banks. No preservation is inferred merely
from a high-level arithmetic formula. -/
namespace Cryptopals.P256MixedSchedule

open P256PointAlgebra P256PointSchedule
open P256PointScheduleBounds

def execute {V : Type*} (ops : Ops V) (state : State V) (instruction : Instruction) : Option (State V) :=
  if instruction = .call .multiply then do
    let left ← state.left
    let right ← state.right
    pure (write state .left (ops.multiply left right))
  else P256PointSchedule.execute ops state instruction

def run {V : Type*} (ops : Ops V) : List Instruction → State V → Option (State V)
  | [], state => some state
  | instruction :: rest, state => (execute ops state instruction).bind (run ops rest)

theorem multiply_retains_right {V : Type*} (ops : Ops V) (state : State V) (left right : V)
    (leftKnown : state.left = some left) (rightKnown : state.right = some right) :
    execute ops state (.call .multiply) = some (write state .left (ops.multiply left right)) := by
  simp [execute, leftKnown, rightKnown]

theorem other_calls_unchanged {V : Type*} (ops : Ops V) (state : State V) (instruction : Instruction)
    (other : instruction ≠ .call .multiply) :
    execute ops state instruction = P256PointSchedule.execute ops state instruction := by simp [execute, other]

theorem run_append {V : Type*} (ops : Ops V) (left right : List Instruction) (state : State V) :
    run ops (left ++ right) state = (run ops left state).bind (run ops right) := by
  induction left generalizing state with
  | nil => rfl
  | cons instruction rest ih =>
      simp only [List.cons_append, run]
      cases execute ops state instruction with
      | none => rfl
      | some next => exact ih next

theorem execute_bound {V : Type*} (P : V → Prop) (ops : Ops V)
    (laws : OpRel (fun a b => a = b ∧ P a) ops ops) (instruction : Instruction) (state next : State V)
    (within : Bounded P state) (step : execute ops state instruction = some next) : Bounded P next := by
  by_cases same : instruction = .call .multiply
  · subst instruction
    cases left : state.left with
    | none => simp [execute, left] at step
    | some a =>
        cases right : state.right with
        | none => simp [execute, left, right] at step
        | some b =>
            rw [multiply_retains_right ops state a b left right] at step
            cases step
            exact write_bound P state .left _ within (laws.multiply a b a b ⟨rfl, within.1 a left⟩ ⟨rfl, within.2.1 b right⟩).2
  · exact P256PointScheduleBounds.execute_bound P ops laws instruction state next within
      ((other_calls_unchanged ops state instruction same) ▸ step)

theorem run_bound {V : Type*} (P : V → Prop) (ops : Ops V)
    (laws : OpRel (fun a b => a = b ∧ P a) ops ops) (code : List Instruction) (state finalState : State V)
    (within : Bounded P state) (finished : run ops code state = some finalState) : Bounded P finalState := by
  induction code generalizing state with
  | nil => cases finished; exact within
  | cons instruction rest ih =>
      cases current : execute ops state instruction with
      | none => simp only [run, current, Option.bind_none] at finished; cases finished
      | some next =>
          simp only [run, current, Option.bind_some] at finished
          exact ih next (execute_bound P ops laws instruction state next within current) finished

theorem prefix_succeeds {V : Type*} (ops : Ops V) (code : List Instruction) (state finalState : State V)
    (finished : run ops code state = some finalState) (count : Nat) :
    ∃ next, run ops (code.take count) state = some next := by
  have partition := run_append ops (code.take count) (code.drop count) state
  rw [List.take_append_drop, finished] at partition
  cases current : run ops (code.take count) state with
  | none => rw [current] at partition; cases partition
  | some next => exact ⟨next, rfl⟩

theorem every_prefix_bound {V : Type*} (P : V → Prop) (ops : Ops V)
    (laws : OpRel (fun a b => a = b ∧ P a) ops ops) (code : List Instruction) (state finalState : State V)
    (within : Bounded P state) (finished : run ops code state = some finalState) (count : Nat) :
    ∃ next, run ops (code.take count) state = some next ∧ Bounded P next := by
  obtain ⟨next, executed⟩ := prefix_succeeds ops code state finalState finished count
  exact ⟨next, executed, run_bound P ops laws (code.take count) state next within executed⟩

end Cryptopals.P256MixedSchedule
