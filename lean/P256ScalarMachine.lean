import P256ScalarAlgebra

set_option autoImplicit false

/-! Caller point registers are initially unknown. Every actual read must
succeed; even the two source copies consume both already-computed inputs. -/
namespace Cryptopals.P256ScalarMachine

open P256ScalarAlgebra

inductive Control where | magnitude | zero
  deriving DecidableEq

inductive Instruction where
  | double : Nat → Nat → Instruction
  | select : Nat → Instruction
  | negate : Nat → Instruction
  | add : Nat → Nat → Nat → Instruction
  | move : Nat → Nat → Nat → Control → Instruction
  deriving DecidableEq

structure State (V : Type*) where
  registers : Nat → Option V

def put {V : Type*} (state : State V) (destination : Nat) (value : V) : State V :=
  ⟨Function.update state.registers destination (some value)⟩

def initial {V : Type*} (point : V) : State V := ⟨Function.update (fun _ => none) 0 (some point)⟩

def control (magnitude zeroFlag : Nat) : Control → Nat | .magnitude => magnitude | .zero => zeroFlag

def execute {V : Type*} (ops : Ops V) (magnitude sign zeroFlag : Nat) (state : State V) : Instruction → Option (State V)
  | .double destination source => (state.registers source).map (fun value => put state destination (ops.double value))
  | .select destination => some (put state destination (ops.select magnitude))
  | .negate destination => (state.registers destination).map (fun value => put state destination (ops.negate value sign))
  | .add destination left right => do
      let a ← state.registers left
      let b ← state.registers right
      pure (put state destination (ops.add a b))
  | .move destination left right flag => do
      let a ← state.registers left
      let b ← state.registers right
      pure (put state destination (ops.move a b (control magnitude zeroFlag flag)))

def run {V : Type*} (ops : Ops V) (magnitude sign zeroFlag : Nat) : List Instruction → State V → Option (State V)
  | [], state => some state
  | instruction :: rest, state => (execute ops magnitude sign zeroFlag state instruction).bind (run ops magnitude sign zeroFlag rest)

def Bounded {V : Type*} (P : V → Prop) (state : State V) : Prop := ∀ index value, state.registers index = some value → P value

theorem put_bound {V : Type*} (P : V → Prop) (state : State V) (within : Bounded P state)
    (destination : Nat) (value : V) (valueBound : P value) : Bounded P (put state destination value) := by
  intro index other present
  by_cases same : index = destination
  · subst index
    simp only [put, Function.update_self, Option.some.injEq] at present
    exact present ▸ valueBound
  · exact within index other (by simpa only [put, Function.update_of_ne same] using present)

theorem initial_bound {V : Type*} (P : V → Prop) (point : V) (within : P point) : Bounded P (initial point) := by
  intro index value present
  by_cases zero : index = 0
  · subst index
    simp only [initial, Function.update_self, Option.some.injEq] at present
    exact present ▸ within
  · simp only [initial, Function.update_of_ne zero] at present
    cases present

theorem execute_bound {V : Type*} (P : V → Prop) (ops : Ops V)
    (laws : OpRel (fun a b => a = b ∧ P a) ops ops) (magnitude sign zeroFlag : Nat)
    (state next : State V) (within : Bounded P state) (instruction : Instruction)
    (executed : execute ops magnitude sign zeroFlag state instruction = some next) : Bounded P next := by
  cases instruction with
  | select destination =>
      cases executed
      exact put_bound P state within destination _ (laws.select magnitude).2
  | double destination source =>
      cases present : state.registers source with
      | none => simp [execute, present] at executed
      | some value =>
          simp only [execute, present, Option.map_some, Option.some.injEq] at executed
          subst next
          exact put_bound P state within destination _ (laws.double value value ⟨rfl, within source value present⟩).2
  | negate destination =>
      cases present : state.registers destination with
      | none => simp [execute, present] at executed
      | some value =>
          simp only [execute, present, Option.map_some, Option.some.injEq] at executed
          subst next
          exact put_bound P state within destination _ (laws.negate value value sign ⟨rfl, within destination value present⟩).2
  | add destination left right | move destination left right _ =>
      cases lhs : state.registers left with
      | none => simp [execute, lhs] at executed
      | some a =>
          cases rhs : state.registers right with
          | none => simp [execute, lhs, rhs] at executed
          | some b =>
              simp [execute, lhs, rhs] at executed
              subst next
              first
              | exact put_bound P state within destination _ (laws.add a b a b ⟨rfl, within left a lhs⟩ ⟨rfl, within right b rhs⟩).2
              | exact put_bound P state within destination _ (laws.move a b a b _ ⟨rfl, within left a lhs⟩ ⟨rfl, within right b rhs⟩).2

theorem run_bound {V : Type*} (P : V → Prop) (ops : Ops V) (laws : OpRel (fun a b => a = b ∧ P a) ops ops)
    (magnitude sign zeroFlag : Nat) (code : List Instruction) (state next : State V) (within : Bounded P state)
    (executed : run ops magnitude sign zeroFlag code state = some next) : Bounded P next := by
  induction code generalizing state with
  | nil => cases executed; exact within
  | cons first rest ih =>
      cases middle : execute ops magnitude sign zeroFlag state first with
      | none => simp [run, middle] at executed
      | some current =>
          simp only [run, middle, Option.bind_some] at executed
          exact ih current (execute_bound P ops laws magnitude sign zeroFlag state current within first middle) executed

theorem run_append {V : Type*} (ops : Ops V) (magnitude sign zeroFlag : Nat) (left right : List Instruction) (state : State V) :
    run ops magnitude sign zeroFlag (left ++ right) state =
      (run ops magnitude sign zeroFlag left state).bind (run ops magnitude sign zeroFlag right) := by
  induction left generalizing state with
  | nil => rfl
  | cons first rest ih =>
      simp only [List.cons_append, run, ih, Option.bind_assoc]

end Cryptopals.P256ScalarMachine
