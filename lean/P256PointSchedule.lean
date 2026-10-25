import P256PointAlgebra
import Mathlib.Logic.Function.Basic

set_option autoImplicit false

/-! Word-bank dataflow for the complete point body. A primitive call kills
every bank not supplied by its proved output contract. Reading such a bank
fails, so an unproved callee preservation fact cannot enter composition.
Frame/output slots denote independent four-word mathematical arrays. -/
namespace Cryptopals.P256PointSchedule

open P256PointAlgebra

inductive Bank where
  | left
  | right
  deriving DecidableEq

inductive Call where
  | multiply
  | square
  | add
  | double
  | subtract
  | half
  deriving DecidableEq

inductive Instruction where
  | load : Bank → Nat → Instruction
  | store : Bank → Nat → Instruction
  | copy : Bank → Bank → Instruction
  | output : Bank → Nat → Instruction
  | call : Call → Instruction
  deriving DecidableEq

structure State (V : Type*) where
  left : Option V
  right : Option V
  frame : Nat → V
  output : Nat → Option V

def read {V : Type*} (state : State V) : Bank → Option V
  | .left => state.left
  | .right => state.right

def write {V : Type*} (state : State V) : Bank → V → State V
  | .left, value => { state with left := some value }
  | .right, value => { state with right := some value }

def returned {V : Type*} (state : State V) (bank : Bank) (value : V) : State V :=
  write { state with left := none, right := none } bank value

def execute {V : Type*} (ops : Ops V) (state : State V) : Instruction → Option (State V)
  | .load bank slot => some (write state bank (state.frame slot))
  | .store bank slot => (read state bank).map (fun value => { state with frame := Function.update state.frame slot value })
  | .copy source destination => (read state source).map (write state destination)
  | .output bank slot => (read state bank).map (fun value => { state with output := Function.update state.output slot (some value) })
  | .call .multiply => do
      let left ← state.left
      let right ← state.right
      pure (returned state .left (ops.multiply left right))
  | .call .square => state.left.map (fun value => returned state .left (ops.square value))
  | .call .add => do
      let left ← state.left
      let right ← state.right
      pure (returned state .right (ops.add left right))
  | .call .double => state.left.map (fun value => returned state .right (ops.double value))
  | .call .subtract => do
      let left ← state.left
      let right ← state.right
      pure (returned state .left (ops.subtract left right))
  | .call .half => state.left.map (fun value => returned state .left (ops.half value))

def run {V : Type*} (ops : Ops V) : List Instruction → State V → Option (State V)
  | [], state => some state
  | instruction :: rest, state => (execute ops state instruction).bind (run ops rest)

def initial {V : Type*} (zero : V) (input : Point V) : State V :=
  ⟨none, none, fun index => if index = 0 then input.x else if index = 1 then input.y else if index = 2 then input.z else zero,
    fun _ => none⟩

def output {V : Type*} (state : State V) : Option (Point V) := do
  let x ← state.output 0
  let y ← state.output 1
  let z ← state.output 2
  pure ⟨x, y, z⟩

theorem run_append {V : Type*} (ops : Ops V) (left right : List Instruction) (state : State V) :
    run ops (left ++ right) state = (run ops left state).bind (run ops right) := by
  induction left generalizing state with
  | nil => rfl
  | cons instruction rest ih =>
      simp only [List.cons_append, run]
      cases execute ops state instruction with
      | none => rfl
      | some next => exact ih next

theorem call_kills_unproved_bank {V : Type*} (state : State V) (value : V) :
    (returned state .left value).right = none ∧ (returned state .right value).left = none := ⟨rfl, rfl⟩

end Cryptopals.P256PointSchedule
