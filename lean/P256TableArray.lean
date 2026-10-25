import P256TableLayout

set_option autoImplicit false

/-! Full interleaved caller computation using actual 192-word Arrays.
Each store executes twelve indexed writes. Its projection refines the
unknown-slot machine without assuming final table entries in advance. -/
namespace Cryptopals.P256TableArray

open P256PointAlgebra P256CarryLimb
open P256TableMachine (Instruction)

structure State where
  registers : Nat → Option (Point Words)
  memory : Array Nat

def initial (input : Point Words) : State := ⟨(P256TableMachine.initial input).registers, Array.replicate 192 0⟩

def put (state : State) (destination : Nat) (value : Point Words) : State :=
  { state with registers := Function.update state.registers destination (some value) }

def execute (ops : P256TableAlgebra.Ops (Point Words)) (state : State) : Instruction → Option State
  | .double destination source => (state.registers source).map (fun value => put state destination (ops.double value))
  | .add destination left right => do
      let a ← state.registers left
      let b ← state.registers right
      pure (put state destination (ops.add a b))
  | .store source slot =>
      if slot < 16 then (state.registers source).map (fun value =>
        { state with memory := P256TableLayout.storePoint state.memory slot value }) else none

def run (ops : P256TableAlgebra.Ops (Point Words)) : List Instruction → State → Option State
  | [], state => some state
  | instruction :: rest, state => (execute ops state instruction).bind (run ops rest)

def Valid : Instruction → Prop
  | .store _ slot => slot < 16
  | _ => True

def check : Instruction → Bool
  | .store _ slot => decide (slot < 16)
  | _ => true

def Related (model : P256TableMachine.State (Point Words)) (array : State) : Prop :=
  array.registers = model.registers ∧ array.memory.size = 192 ∧
    ∀ slot, slot < 16 → ∀ value, model.table slot = some value →
      P256TableLayout.readPoint (P256TableLayout.arrayView array.memory) slot = value

theorem initial_related (input : Point Words) : Related (P256TableMachine.initial input) (initial input) := by
  refine ⟨rfl, by simp [initial], ?_⟩
  intro slot slotBound value impossible
  cases impossible

theorem put_related (model : P256TableMachine.State (Point Words)) (array : State)
    (related : Related model array) (destination : Nat) (value : Point Words) :
    Related (P256TableMachine.write model destination value) (put array destination value) := by
  refine ⟨?_, related.2⟩
  change Function.update array.registers destination (some value) = Function.update model.registers destination (some value)
  rw [related.1]

theorem updated_memory_related (model : P256TableMachine.State (Point Words)) (array : State)
    (related : Related model array) (slot : Nat) (value : Point Words) (memory : Array Nat)
    (size : memory.size = 192)
    (selfRead : P256TableLayout.readPoint (P256TableLayout.arrayView memory) slot = value)
    (otherRead : ∀ other, other < 16 → other ≠ slot →
      P256TableLayout.readPoint (P256TableLayout.arrayView memory) other =
        P256TableLayout.readPoint (P256TableLayout.arrayView array.memory) other) :
    Related { model with table := Function.update model.table slot (some value) }
      { array with memory := memory } := by
  refine ⟨related.1, size, ?_⟩
  intro other otherBound found stored
  by_cases same : other = slot
  · subst other
    simp only [Function.update_self, Option.some.injEq] at stored
    subst found
    exact selfRead
  · rw [otherRead other otherBound same]
    exact related.2.2 other otherBound found (by simpa only [Function.update_of_ne same] using stored)

theorem store_related (model : P256TableMachine.State (Point Words)) (array : State)
    (related : Related model array) (slot : Nat) (slotBound : slot < 16) (value : Point Words) :
    Related { model with table := Function.update model.table slot (some value) }
      { array with memory := P256TableLayout.storePoint array.memory slot value } := by
  apply updated_memory_related model array related slot value (P256TableLayout.storePoint array.memory slot value)
  · exact (P256TableLayout.store_point_size array.memory slot value).trans related.2.1
  · exact P256TableLayout.read_stored_point array.memory slot value related.2.1 slotBound
  · intro other _ different
    rw [P256TableLayout.store_point_exact array.memory slot value related.2.1 slotBound]
    exact P256TableLayout.read_other_row (P256TableLayout.arrayView array.memory) value slot other different

theorem execute_refines (ops : P256TableAlgebra.Ops (Point Words)) (instruction : Instruction)
    (model next : P256TableMachine.State (Point Words)) (array : State)
    (related : Related model array) (valid : Valid instruction)
    (step : P256TableMachine.execute ops model instruction = some next) :
    ∃ result, execute ops array instruction = some result ∧ Related next result := by
  cases instruction with
  | double destination source =>
      cases value : model.registers source with
      | none => simp [P256TableMachine.execute, value] at step
      | some a =>
          simp only [P256TableMachine.execute, value, Option.map_some, Option.some.injEq] at step
          subst next
          exact ⟨put array destination (ops.double a), by simp only [execute, related.1, value, Option.map_some],
            put_related model array related destination _⟩
  | add destination left right =>
      cases lhs : model.registers left with
      | none => simp [P256TableMachine.execute, lhs] at step
      | some a =>
          cases rhs : model.registers right with
          | none => simp [P256TableMachine.execute, lhs, rhs] at step
          | some b =>
              simp [P256TableMachine.execute, lhs, rhs] at step
              subst next
              exact ⟨put array destination (ops.add a b), by simp [execute, related.1, lhs, rhs],
                put_related model array related destination _⟩
  | store source slot =>
      cases value : model.registers source with
      | none => simp [P256TableMachine.execute, value] at step
      | some a =>
          simp only [P256TableMachine.execute, value, Option.map_some, Option.some.injEq] at step
          subst next
          refine ⟨{ array with memory := P256TableLayout.storePoint array.memory slot a }, ?_, store_related model array related slot valid a⟩
          simp [execute, show slot < 16 from valid, related.1, value]

theorem run_refines (ops : P256TableAlgebra.Ops (Point Words)) (code : List Instruction)
    (model finalState : P256TableMachine.State (Point Words)) (array : State)
    (related : Related model array) (valid : ∀ instruction ∈ code, Valid instruction)
    (finished : P256TableMachine.run ops code model = some finalState) :
    ∃ result, run ops code array = some result ∧ Related finalState result := by
  induction code generalizing model array with
  | nil => cases finished; exact ⟨array, rfl, related⟩
  | cons first rest ih =>
      cases current : P256TableMachine.execute ops model first with
      | none => simp only [P256TableMachine.run, current, Option.bind_none] at finished; cases finished
      | some next =>
          simp only [P256TableMachine.run, current, Option.bind_some] at finished
          obtain ⟨middle, executed, middleRel⟩ := execute_refines ops first model next array related (valid first (by simp)) current
          obtain ⟨result, done, finalRel⟩ := ih next middle middleRel (fun instruction member => valid instruction (by simp [member])) finished
          exact ⟨result, by rw [run, executed]; exact done, finalRel⟩

theorem source_slots_checked : P256TableProgram.program.all check = true := by rfl

theorem source_slots_valid : ∀ instruction ∈ P256TableProgram.program, Valid instruction := by
  intro instruction member
  have checked := (List.all_eq_true.mp source_slots_checked) instruction member
  cases instruction with
  | double _ _ => trivial
  | add _ _ _ => trivial
  | store _ _ => simpa only [check, Valid, decide_eq_true_eq] using checked

theorem complete_array (input : Point Words) :
    ∃ array, run P256TableRaw.words P256TableProgram.program (initial input) = some array ∧ array.memory.size = 192 ∧
      ∀ slot (within : slot < 16), P256TableLayout.readPoint (P256TableLayout.arrayView array.memory) slot =
        (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.words input))[slot]'(by rw [P256TableAlgebra.entries_length]; exact within) := by
  obtain ⟨model, done, _⟩ := P256TableSource.complete_succeeds P256TableRaw.words input
  obtain ⟨array, finished, relation⟩ := run_refines P256TableRaw.words P256TableProgram.program _ model (initial input)
    (initial_related input) source_slots_valid done
  refine ⟨array, finished, relation.2.1, ?_⟩
  intro slot within
  exact relation.2.2 slot within _ (P256TableSource.complete_lookup _ input model done slot within)

end Cryptopals.P256TableArray
