import P256PointSchedule

set_option autoImplicit false

/-! Bounds at every source dataflow prefix, including all frame writes,
output writes and deliberately invalidated banks. Failure is never supplied
away: prefix success is derived from the complete successful source theorem. -/
namespace Cryptopals.P256PointScheduleBounds

open P256PointSchedule P256PointAlgebra

def OptionBound {V : Type*} (P : V → Prop) (value : Option V) : Prop := ∀ v, value = some v → P v

def Bounded {V : Type*} (P : V → Prop) (state : State V) : Prop :=
  OptionBound P state.left ∧ OptionBound P state.right ∧
    (∀ index, P (state.frame index)) ∧ ∀ index, OptionBound P (state.output index)

theorem some_bound {V : Type*} (P : V → Prop) (value : V) (within : P value) : OptionBound P (some value) := by
  intro other equal
  cases equal
  exact within

theorem none_bound {V : Type*} (P : V → Prop) : OptionBound P none := by
  intro other equal
  cases equal

theorem read_bound {V : Type*} (P : V → Prop) (state : State V) (within : Bounded P state) (bank : Bank) :
    OptionBound P (read state bank) := by cases bank; exact within.1; exact within.2.1

theorem write_bound {V : Type*} (P : V → Prop) (state : State V) (bank : Bank) (value : V)
    (within : Bounded P state) (valueBound : P value) : Bounded P (write state bank value) := by
  cases bank
  · exact ⟨some_bound P value valueBound, within.2⟩
  · exact ⟨within.1, some_bound P value valueBound, within.2.2⟩

theorem returned_bound {V : Type*} (P : V → Prop) (state : State V) (bank : Bank) (value : V)
    (within : Bounded P state) (valueBound : P value) : Bounded P (returned state bank value) :=
  write_bound P _ bank value ⟨none_bound P, none_bound P, within.2.2⟩ valueBound

theorem frame_bound {V : Type*} (P : V → Prop) (state : State V) (slot : Nat) (value : V)
    (within : Bounded P state) (valueBound : P value) :
    Bounded P { state with frame := Function.update state.frame slot value } := by
  refine ⟨within.1, within.2.1, ?_, within.2.2.2⟩
  intro index
  by_cases same : index = slot
  · subst index; simpa only [Function.update_self] using valueBound
  · simpa only [Function.update_of_ne same] using within.2.2.1 index

theorem output_bound {V : Type*} (P : V → Prop) (state : State V) (slot : Nat) (value : V)
    (within : Bounded P state) (valueBound : P value) :
    Bounded P { state with output := Function.update state.output slot (some value) } := by
  refine ⟨within.1, within.2.1, within.2.2.1, ?_⟩
  intro index
  by_cases same : index = slot
  · subst index; simpa only [Function.update_self] using some_bound P value valueBound
  · simpa only [Function.update_of_ne same] using within.2.2.2 index

theorem mapped_bound {V : Type*} (P : V → Prop) (source : Option V) (transform : V → State V) (next : State V)
    (within : OptionBound P source) (preserves : ∀ v, P v → Bounded P (transform v))
    (step : source.map transform = some next) : Bounded P next := by
  cases source with
  | none => cases step
  | some value => cases step; exact preserves value (within value rfl)

theorem binary_bound {V : Type*} (P : V → Prop) (state next : State V) (bank : Bank) (operation : V → V → V)
    (within : Bounded P state) (preserves : ∀ a b, P a → P b → P (operation a b))
    (step : (state.left.bind (fun a => state.right.bind (fun b => some (returned state bank (operation a b))))) = some next) :
    Bounded P next := by
  cases left : state.left with
  | none => simp only [left, Option.bind_none] at step; cases step
  | some a =>
      cases right : state.right with
      | none => simp only [left, right, Option.bind_some, Option.bind_none] at step; cases step
      | some b =>
          simp only [left, right, Option.bind_some, Option.some.injEq] at step
          rw [← step]
          exact returned_bound P state bank _ within (preserves a b (within.1 a left) (within.2.1 b right))

theorem execute_bound {V : Type*} (P : V → Prop) (ops : Ops V)
    (laws : OpRel (fun a b => a = b ∧ P a) ops ops) (instruction : Instruction) (state next : State V)
    (within : Bounded P state) (step : execute ops state instruction = some next) : Bounded P next := by
  cases instruction with
  | load bank slot => cases step; exact write_bound P state bank _ within (within.2.2.1 slot)
  | store bank slot => exact mapped_bound P _ _ next (read_bound P state within bank) (fun v bound => frame_bound P state slot v within bound) step
  | copy source destination => exact mapped_bound P _ _ next (read_bound P state within source) (fun v bound => write_bound P state destination v within bound) step
  | output bank slot => exact mapped_bound P _ _ next (read_bound P state within bank) (fun v bound => output_bound P state slot v within bound) step
  | call call =>
      cases call with
      | multiply => exact binary_bound P state next .left ops.multiply within (fun a b ha hb => (laws.multiply a b a b ⟨rfl, ha⟩ ⟨rfl, hb⟩).2) step
      | add => exact binary_bound P state next .right ops.add within (fun a b ha hb => (laws.add a b a b ⟨rfl, ha⟩ ⟨rfl, hb⟩).2) step
      | subtract => exact binary_bound P state next .left ops.subtract within (fun a b ha hb => (laws.subtract a b a b ⟨rfl, ha⟩ ⟨rfl, hb⟩).2) step
      | square => exact mapped_bound P state.left _ next within.1 (fun a ha => returned_bound P state .left _ within (laws.square a a ⟨rfl, ha⟩).2) step
      | double => exact mapped_bound P state.left _ next within.1 (fun a ha => returned_bound P state .right _ within (laws.double a a ⟨rfl, ha⟩).2) step
      | half => exact mapped_bound P state.left _ next within.1 (fun a ha => returned_bound P state .left _ within (laws.half a a ⟨rfl, ha⟩).2) step

theorem run_bound {V : Type*} (P : V → Prop) (ops : Ops V) (laws : OpRel (fun a b => a = b ∧ P a) ops ops)
    (code : List Instruction) (state finalState : State V) (within : Bounded P state)
    (finished : run ops code state = some finalState) : Bounded P finalState := by
  induction code generalizing state with
  | nil => cases finished; exact within
  | cons instruction rest ih =>
      cases current : execute ops state instruction with
      | none => simp only [run, current, Option.bind_none] at finished; cases finished
      | some next =>
          simp only [run, current, Option.bind_some] at finished
          exact ih next (execute_bound P ops laws instruction state next within current) finished

theorem initial_bound {V : Type*} (P : V → Prop) (zero : V) (input : Point V)
    (zeroBound : P zero) (within : P input.x ∧ P input.y ∧ P input.z) : Bounded P (initial zero input) := by
  refine ⟨none_bound P, none_bound P, ?_, fun _ => none_bound P⟩
  intro index
  dsimp only [initial]
  split_ifs <;> first | exact within.1 | exact within.2.1 | exact within.2.2 | exact zeroBound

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

end Cryptopals.P256PointScheduleBounds
