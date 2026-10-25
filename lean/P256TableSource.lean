import P256TableProgram

set_option autoImplicit false

/-! Every original temporary update and all sixteen actual table slots,
including the preserved caller input. No successful trace is supplied. -/
namespace Cryptopals.P256TableSource

open P256TableAlgebra P256TableMachine

def build {V : Type*} (ops : Ops V) (input : V) : Option (List V) :=
  (run ops P256TableProgram.program (initial input)).bind readTable

set_option maxRecDepth 8192 in
theorem complete_table {V : Type*} (ops : Ops V) (input : V) :
    build ops input = some (entries (calculate ops input)) := by rfl

theorem complete_succeeds {V : Type*} (ops : Ops V) (input : V) :
    ∃ state, run ops P256TableProgram.program (initial input) = some state ∧
      readTable state = some (entries (calculate ops input)) := by
  have finished := complete_table ops input
  cases current : run ops P256TableProgram.program (initial input) with
  | none => simp only [build, current, Option.bind_none] at finished; cases finished
  | some state =>
      exact ⟨state, rfl, by simpa only [build, current, Option.bind_some] using finished⟩

def slots {V : Type*} (state : State V) : List (Option V) := (List.range 16).map state.table

set_option maxRecDepth 8192 in
theorem complete_slots {V : Type*} (ops : Ops V) (input : V) :
    (run ops P256TableProgram.program (initial input)).map slots =
      some ((entries (calculate ops input)).map some) := by rfl

theorem lookup_from_slots {V : Type*} (state : State V) (values : List V) (size : values.length = 16)
    (view : slots state = values.map some) (index : Nat) (within : index < 16) :
    state.table index = some (values[index]'(by omega)) := by
  have atIndex := congrArg (fun list => list[index]?) view
  simp only [slots, List.getElem?_map, List.getElem?_range within, Option.map_some,
    List.getElem?_eq_getElem (show index < values.length by omega)] at atIndex
  exact Option.some.inj atIndex

theorem complete_lookup {V : Type*} (ops : Ops V) (input : V) (state : State V)
    (done : run ops P256TableProgram.program (initial input) = some state) (index : Nat) (within : index < 16) :
    state.table index = some ((entries (calculate ops input))[index]'(by rw [entries_length]; exact within)) := by
  have view := complete_slots ops input
  rw [done, Option.map_some, Option.some.injEq] at view
  exact lookup_from_slots state _ (entries_length _) view index within

set_option maxRecDepth 8192 in
theorem input_preserved {V : Type*} (ops : Ops V) (input : V) :
    (run ops P256TableProgram.program (initial input)).map (fun state => state.registers 0) = some (some input) := by rfl

theorem every_prefix {V : Type*} (P : V → Prop) (ops : Ops V)
    (laws : OpRel (fun a b => a = b ∧ P a) ops ops) (input : V) (within : P input) (count : Nat) :
    ∃ next, run ops (P256TableProgram.program.take count) (initial input) = some next ∧ Bounded P next := by
  obtain ⟨state, done, _⟩ := complete_succeeds ops input
  exact P256TableMachine.every_prefix P ops laws _ _ state (initial_bound P input within) done count

end Cryptopals.P256TableSource
