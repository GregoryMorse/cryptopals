import SEAHeightProgram

set_option autoImplicit false

/-! A property of the instruction at a selected position survives every
later fresh register write. This avoids expanding an entire source program
to establish one output's height or canonical range. -/
namespace Cryptopals.SEAHeightProgramPositions

open SEAHeightProgram SEAStateResult

theorem propagate_old {O S : Type} (ops : Arithmetic O S) (code : List (Instruction O))
    (next : Nat) (widths : Widths) (register : Nat) (old : register < next) :
    propagate ops code next widths register=widths register := by
  induction code generalizing next widths with
  | nil => rfl
  | cons first rest ih =>
    rw [propagate,ih (next+1) _ (by omega)]
    exact Function.update_of_ne (Nat.ne_of_lt old) _ _

theorem selected_height {O S : Type} (ops : Arithmetic O S) (code : List (Instruction O))
    (next index height : Nat) (widths : Widths) (instruction : Instruction O)
    (selected : code[index]?=some instruction)
    (constant : ∀ left right, ops.height instruction.operation left right=height) :
    propagate ops code next widths (next+index)=height := by
  induction code generalizing next widths index with
  | nil => simp only [List.getElem?_nil] at selected; contradiction
  | cons first rest ih =>
    cases index with
    | zero =>
      have same : first=instruction := Option.some.inj selected
      subst instruction
      simp only [Nat.add_zero,propagate]
      rw [propagate_old ops rest (next+1) _ next (by omega),Function.update_self]
      exact constant _ _
    | succ index =>
      have chosen : rest[index]?=some instruction := selected
      have later := ih (next+1) index (Function.update widths next (instructionHeight ops widths first)) chosen
      change propagate ops rest (next+1) _ (next+(index+1))=height
      rw [show next+(index+1)=(next+1)+index by omega]
      exact later

theorem returned_selected {O S : Type} (ops : Arithmetic O S) (marked : O → Prop) (property : Int → Prop)
    (law : ∀ op, marked op → ∀ left right state value,
      (ops.execute op left right state).value=some value → property value)
    (code : List (Instruction O)) (next index : Nat) (env answer : Environment) (state : S)
    (instruction : Instruction O) (selected : code[index]?=some instruction) (good : marked instruction.operation)
    (returned : (run ops code next env state).value=some answer) : property (answer (next+index)) := by
  induction code generalizing next index env state with
  | nil => simp only [List.getElem?_nil] at selected; contradiction
  | cons first rest ih =>
    obtain ⟨value,found,later⟩ := returned_bind _ _ state answer returned
    cases index with
    | zero =>
      have same : first=instruction := Option.some.inj selected
      subst instruction
      have original := law first.operation good (env first.left) (env first.right) state value found
      have retained := old_registers ops rest (next+1) (Function.update env next value) answer _ later next (by omega)
      rw [Function.update_self] at retained
      simpa only [Nat.add_zero,retained] using original
    | succ index =>
      have chosen : rest[index]?=some instruction := selected
      have following := ih (next+1) index (Function.update env next value) _ chosen later
      rw [show next+Nat.succ index=(next+1)+index by omega]
      exact following

end Cryptopals.SEAHeightProgramPositions
