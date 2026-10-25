import WordRegisterRenaming
import WordRegisterFrame
import WordSquareCrosses

set_option autoImplicit false

/-! Four/six-word views of register banks and fixed word-array slots. -/
namespace Cryptopals.WordRegisterViews

open WordRegisterMachine P256CarryLimb WordSquareCrosses

def words4 (state : State) (a b c d : Nat) : Words :=
  ⟨state.registers a, state.registers b, state.registers c, state.registers d⟩

def words6 (state : State) (a b c d e f : Nat) : Words6 :=
  ⟨state.registers a, state.registers b, state.registers c, state.registers d, state.registers e, state.registers f⟩

theorem four_rename (mapping : Nat → Nat) (state : State) (a b c d : Nat) :
    words4 (WordRegisterRenaming.project mapping state) a b c d =
      words4 state (mapping a) (mapping b) (mapping c) (mapping d) := rfl

theorem six_rename (mapping : Nat → Nat) (state : State) (a b c d e f : Nat) :
    words6 (WordRegisterRenaming.project mapping state) a b c d e f =
      words6 state (mapping a) (mapping b) (mapping c) (mapping d) (mapping e) (mapping f) := rfl

theorem four_run_transfer (base : Nat) (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State) (code : List Instruction) (a b c d : Nat) :
    words4 (run base (code.map (WordRegisterRenaming.instruction mapping)) state)
      (mapping a) (mapping b) (mapping c) (mapping d) =
      words4 (run base code (WordRegisterRenaming.project mapping state)) a b c d :=
  (four_rename mapping (run base (code.map (WordRegisterRenaming.instruction mapping)) state) a b c d).symm.trans
    (congrArg (fun result => words4 result a b c d)
      (WordRegisterRenaming.run_project base mapping mapping.injective low high state code))

theorem flag_run_transfer (base : Nat) (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State) (code : List Instruction) :
    (run base (code.map (WordRegisterRenaming.instruction mapping)) state).carry =
      (run base code (WordRegisterRenaming.project mapping state)).carry := by
  have projected := WordRegisterRenaming.run_project base mapping mapping.injective low high state code
  have flags := congrArg State.carry projected
  exact flags

theorem pair_run_transfer (base : Nat) (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State) (code : List Instruction) (a b c d : Nat) :
    (words4 (run base (code.map (WordRegisterRenaming.instruction mapping)) state)
      (mapping a) (mapping b) (mapping c) (mapping d),
      (run base (code.map (WordRegisterRenaming.instruction mapping)) state).carry) =
    (words4 (run base code (WordRegisterRenaming.project mapping state)) a b c d,
      (run base code (WordRegisterRenaming.project mapping state)).carry) := by
  congr 1
  · exact four_run_transfer base mapping low high state code a b c d
  · exact flag_run_transfer base mapping low high state code

theorem four_frame (base : Nat) (state : State) (code : List Instruction) (a b c d : Nat)
    (outside : ∀ instruction ∈ code, ∀ index ∈ [a, b, c, d], index ∉ WordRegisterFrame.writes instruction) :
    words4 (run base code state) a b c d = words4 state a b c d := by
  unfold words4
  congr 1
  · exact WordRegisterFrame.run_preserves base state code a (fun instruction member => outside instruction member a (by simp))
  · exact WordRegisterFrame.run_preserves base state code b (fun instruction member => outside instruction member b (by simp))
  · exact WordRegisterFrame.run_preserves base state code c (fun instruction member => outside instruction member c (by simp))
  · exact WordRegisterFrame.run_preserves base state code d (fun instruction member => outside instruction member d (by simp))

end Cryptopals.WordRegisterViews
