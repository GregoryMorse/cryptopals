import WordRegisterViews
import WordFiveAddition

set_option autoImplicit false

/-! Five-word views and abstract-code transfer, without expanding a
concrete instruction list while unifying its register projections. -/
namespace Cryptopals.WordRegisterFiveViews

open WordRegisterMachine WordFiveAddition

def words5 (state : State) (a b c d e : Nat) : Words5 :=
  ⟨state.registers a, state.registers b, state.registers c, state.registers d, state.registers e⟩

theorem five_rename (mapping : Nat → Nat) (state : State) (a b c d e : Nat) :
    words5 (WordRegisterRenaming.project mapping state) a b c d e =
      words5 state (mapping a) (mapping b) (mapping c) (mapping d) (mapping e) := rfl

theorem five_run_transfer (base : Nat) (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State) (code : List Instruction) (a b c d e : Nat) :
    words5 (run base (code.map (WordRegisterRenaming.instruction mapping)) state)
      (mapping a) (mapping b) (mapping c) (mapping d) (mapping e) =
      words5 (run base code (WordRegisterRenaming.project mapping state)) a b c d e :=
  (five_rename mapping (run base (code.map (WordRegisterRenaming.instruction mapping)) state) a b c d e).symm.trans
    (congrArg (fun result => words5 result a b c d e)
      (WordRegisterRenaming.run_project base mapping mapping.injective low high state code))

theorem pair_run_transfer (base : Nat) (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State) (code : List Instruction) (a b c d e : Nat) :
    (words5 (run base (code.map (WordRegisterRenaming.instruction mapping)) state)
      (mapping a) (mapping b) (mapping c) (mapping d) (mapping e),
      (run base (code.map (WordRegisterRenaming.instruction mapping)) state).carry) =
      (words5 (run base code (WordRegisterRenaming.project mapping state)) a b c d e,
        (run base code (WordRegisterRenaming.project mapping state)).carry) := by
  congr 1
  · exact five_run_transfer base mapping low high state code a b c d e
  · exact WordRegisterViews.flag_run_transfer base mapping low high state code

end Cryptopals.WordRegisterFiveViews
