import P256TableAlgebra
import P256PointScheduleBounds

set_option autoImplicit false

/-! Source caller objects and independent table slots. Uninitialized
temporaries are unknown; a read of an unknown value fails. In-place calls
read every input before replacing their destination. -/
namespace Cryptopals.P256TableMachine

open P256TableAlgebra
open P256PointScheduleBounds (OptionBound some_bound none_bound)

inductive Instruction where
  | double : Nat → Nat → Instruction
  | add : Nat → Nat → Nat → Instruction
  | store : Nat → Nat → Instruction
  deriving DecidableEq

structure State (V : Type*) where
  registers : Nat → Option V
  table : Nat → Option V

def write {V : Type*} (state : State V) (destination : Nat) (value : V) : State V :=
  { state with registers := Function.update state.registers destination (some value) }

def execute {V : Type*} (ops : Ops V) (state : State V) : Instruction → Option (State V)
  | .double destination source => (state.registers source).map (fun value => write state destination (ops.double value))
  | .add destination left right => do
      let a ← state.registers left
      let b ← state.registers right
      pure (write state destination (ops.add a b))
  | .store source slot => (state.registers source).map (fun value =>
      { state with table := Function.update state.table slot (some value) })

def run {V : Type*} (ops : Ops V) : List Instruction → State V → Option (State V)
  | [], state => some state
  | instruction :: rest, state => (execute ops state instruction).bind (run ops rest)

def initial {V : Type*} (input : V) : State V :=
  ⟨fun index => if index = 0 then some input else none, fun _ => none⟩

def readTable {V : Type*} (state : State V) : Option (List V) :=
  (List.range 16).mapM state.table

def Bounded {V : Type*} (P : V → Prop) (state : State V) : Prop :=
  (∀ i, OptionBound P (state.registers i)) ∧ ∀ i, OptionBound P (state.table i)

theorem updated_bound {V : Type*} (P : V → Prop) (values : Nat → Option V) (index : Nat) (value : V)
    (within : ∀ i, OptionBound P (values i)) (valueBound : P value) :
    ∀ i, OptionBound P (Function.update values index (some value) i) := by
  intro i
  by_cases same : i = index
  · subst i; simpa only [Function.update_self] using some_bound P value valueBound
  · simpa only [Function.update_of_ne same] using within i

theorem write_bound {V : Type*} (P : V → Prop) (state : State V) (destination : Nat) (value : V)
    (within : Bounded P state) (valueBound : P value) : Bounded P (write state destination value) :=
  ⟨updated_bound P state.registers destination value within.1 valueBound, within.2⟩

theorem execute_bound {V : Type*} (P : V → Prop) (ops : Ops V)
    (laws : OpRel (fun a b => a = b ∧ P a) ops ops) (instruction : Instruction) (state next : State V)
    (within : Bounded P state) (step : execute ops state instruction = some next) : Bounded P next := by
  cases instruction with
  | double destination source =>
      cases value : state.registers source with
      | none => simp only [execute, value, Option.map_none] at step; cases step
      | some a =>
          simp only [execute, value, Option.map_some, Option.some.injEq] at step
          rw [← step]
          exact write_bound P state destination _ within (laws.double a a ⟨rfl, within.1 source a value⟩).2
  | add destination left right =>
      cases lhs : state.registers left with
      | none => simp [execute, lhs] at step
      | some a =>
          cases rhs : state.registers right with
          | none => simp [execute, lhs, rhs] at step
          | some b =>
              simp [execute, lhs, rhs] at step
              rw [← step]
              exact write_bound P state destination _ within
                (laws.add a b a b ⟨rfl, within.1 left a lhs⟩ ⟨rfl, within.1 right b rhs⟩).2
  | store source slot =>
      cases value : state.registers source with
      | none => simp only [execute, value, Option.map_none] at step; cases step
      | some a =>
          simp only [execute, value, Option.map_some, Option.some.injEq] at step
          rw [← step]
          exact ⟨within.1, updated_bound P state.table slot a within.2 (within.1 source a value)⟩

theorem run_bound {V : Type*} (P : V → Prop) (ops : Ops V)
    (laws : OpRel (fun a b => a = b ∧ P a) ops ops) (code : List Instruction) (state finalState : State V)
    (within : Bounded P state) (finished : run ops code state = some finalState) : Bounded P finalState := by
  induction code generalizing state with
  | nil => cases finished; exact within
  | cons first rest ih =>
      cases current : execute ops state first with
      | none => simp only [run, current, Option.bind_none] at finished; cases finished
      | some next =>
          simp only [run, current, Option.bind_some] at finished
          exact ih next (execute_bound P ops laws first state next within current) finished

theorem initial_bound {V : Type*} (P : V → Prop) (input : V) (within : P input) : Bounded P (initial input) := by
  refine ⟨?_, fun _ => none_bound P⟩
  intro i
  by_cases zeroIndex : i = 0
  · simp only [initial, zeroIndex, ↓reduceIte]; exact some_bound P input within
  · simp only [initial, zeroIndex, ↓reduceIte]; exact none_bound P

theorem run_append {V : Type*} (ops : Ops V) (left right : List Instruction) (state : State V) :
    run ops (left ++ right) state = (run ops left state).bind (run ops right) := by
  induction left generalizing state with
  | nil => rfl
  | cons first rest ih =>
      simp only [List.cons_append, run]
      cases execute ops state first with
      | none => rfl
      | some next => exact ih next

theorem prefix_succeeds {V : Type*} (ops : Ops V) (code : List Instruction) (state finalState : State V)
    (finished : run ops code state = some finalState) (count : Nat) :
    ∃ next, run ops (code.take count) state = some next := by
  have partition := run_append ops (code.take count) (code.drop count) state
  rw [List.take_append_drop, finished] at partition
  cases current : run ops (code.take count) state with
  | none => rw [current] at partition; cases partition
  | some next => exact ⟨next, rfl⟩

theorem every_prefix {V : Type*} (P : V → Prop) (ops : Ops V)
    (laws : OpRel (fun a b => a = b ∧ P a) ops ops) (code : List Instruction) (state finalState : State V)
    (within : Bounded P state) (finished : run ops code state = some finalState) (count : Nat) :
    ∃ next, run ops (code.take count) state = some next ∧ Bounded P next := by
  obtain ⟨next, done⟩ := prefix_succeeds ops code state finalState finished count
  exact ⟨next, done, run_bound P ops laws _ _ next within done⟩

end Cryptopals.P256TableMachine
