import P256TableArray

set_option autoImplicit false

/-! Every caller and twelve-word-store prefix stays within the proved raw
word domain, including initial zero cells and unpublished temporary values. -/
namespace Cryptopals.P256TableArrayBounds

open P256TableArray P256PointAlgebra P256CarryLimb
open P256PointScheduleBounds (OptionBound some_bound none_bound)

def Bounded (state : State) : Prop :=
  (∀ i, OptionBound P256TableRaw.WordBound (state.registers i)) ∧ state.memory.size = 192 ∧
    ∀ i, P256TableLayout.arrayView state.memory i < radix

theorem initial_bound (input : Point Words) (within : P256TableRaw.WordBound input) : Bounded (initial input) := by
  refine ⟨(P256TableMachine.initial_bound P256TableRaw.WordBound input within).1, by simp [initial], ?_⟩
  intro index
  by_cases inside : index < 192 <;> simp [initial, P256TableLayout.arrayView, inside, radix]

theorem put_bound (state : State) (within : Bounded state) (destination : Nat) (point : Point Words)
    (pointBound : P256TableRaw.WordBound point) : Bounded (put state destination point) :=
  ⟨P256TableMachine.updated_bound P256TableRaw.WordBound state.registers destination point within.1 pointBound, within.2⟩

theorem store_prefix_bound (state : State) (within : Bounded state) (slot : Nat) (slotBound : slot < 16)
    (point : Point Words) (pointBound : P256TableRaw.WordBound point) (count : Nat) (countBound : count ≤ 12) :
    ∀ address, P256TableLayout.arrayView
      (P256TableLayout.copyArrayLoop (P256TableLayout.pointWord point) (12 * slot) 0 count state.memory) address < radix := by
  rw [P256TableLayout.copy_array_refines _ _ _ _ state.memory (by rw [within.2.1]; omega)]
  intro address
  rw [P256TableLayout.copy_loop_at]
  split_ifs
  · exact P256TableLayout.point_word_bound point pointBound _
  · exact within.2.2 address

theorem replaced_memory_bound (state : State) (within : Bounded state) (memory : Array Nat)
    (size : memory.size = 192) (memoryBound : ∀ index, P256TableLayout.arrayView memory index < radix) :
    Bounded { state with memory := memory } := ⟨within.1, size, memoryBound⟩

theorem store_bound (state : State) (within : Bounded state) (slot : Nat) (slotBound : slot < 16)
    (point : Point Words) (pointBound : P256TableRaw.WordBound point) :
    Bounded { state with memory := P256TableLayout.storePoint state.memory slot point } := by
  exact replaced_memory_bound state within (P256TableLayout.storePoint state.memory slot point)
    ((P256TableLayout.store_point_size state.memory slot point).trans within.2.1)
    (store_prefix_bound state within slot slotBound point pointBound 12 (by decide))

theorem execute_bound (state next : State) (instruction : P256TableMachine.Instruction)
    (within : Bounded state) (step : execute P256TableRaw.words state instruction = some next) : Bounded next := by
  cases instruction with
  | double destination source =>
      cases value : state.registers source with
      | none => simp [execute, value] at step
      | some point =>
          simp only [execute, value, Option.map_some, Option.some.injEq] at step
          subst next
          exact put_bound state within destination _ (P256DoubleCorrect.output_bounded point (within.1 source point value))
  | add destination left right =>
      cases lhs : state.registers left with
      | none => simp [execute, lhs] at step
      | some a =>
          cases rhs : state.registers right with
          | none => simp [execute, lhs, rhs] at step
          | some b =>
              simp [execute, lhs, rhs] at step
              subst next
              exact put_bound state within destination _
                (P256AddCorrect.output_bounded a b (within.1 left a lhs) (within.1 right b rhs))
  | store source slot =>
      by_cases fits : slot < 16
      · cases value : state.registers source with
        | none => simp [execute, fits, value] at step
        | some point =>
            simp only [execute, fits, ↓reduceIte, value, Option.map_some, Option.some.injEq] at step
            subst next
            exact store_bound state within slot fits point (within.1 source point value)
      · simp [execute, fits] at step

theorem run_bound (code : List P256TableMachine.Instruction) (state finalState : State)
    (within : Bounded state) (finished : run P256TableRaw.words code state = some finalState) : Bounded finalState := by
  induction code generalizing state with
  | nil => cases finished; exact within
  | cons first rest ih =>
      cases current : execute P256TableRaw.words state first with
      | none => simp only [run, current, Option.bind_none] at finished; cases finished
      | some next =>
          simp only [run, current, Option.bind_some] at finished
          exact ih next (execute_bound state next first within current) finished

theorem run_append (ops : P256TableAlgebra.Ops (Point Words)) (left right : List P256TableMachine.Instruction) (state : State) :
    run ops (left ++ right) state = (run ops left state).bind (run ops right) := by
  induction left generalizing state with
  | nil => rfl
  | cons first rest ih =>
      simp only [List.cons_append, run]
      cases execute ops state first with
      | none => rfl
      | some next => exact ih next

theorem every_prefix (input : Point Words) (within : P256TableRaw.WordBound input) (count : Nat) :
    ∃ state, run P256TableRaw.words (P256TableProgram.program.take count) (initial input) = some state ∧ Bounded state := by
  obtain ⟨finalState, done, _⟩ := complete_array input
  have partition := run_append P256TableRaw.words (P256TableProgram.program.take count) (P256TableProgram.program.drop count) (initial input)
  rw [List.take_append_drop, done] at partition
  cases current : run P256TableRaw.words (P256TableProgram.program.take count) (initial input) with
  | none => rw [current] at partition; cases partition
  | some state => exact ⟨state, rfl, run_bound _ _ state (initial_bound input within) current⟩

end Cryptopals.P256TableArrayBounds
