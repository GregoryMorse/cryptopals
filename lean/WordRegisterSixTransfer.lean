import WordRegisterViews

set_option autoImplicit false

/-! Six-word abstract-code projection, including the independent flag. -/
namespace Cryptopals.WordRegisterSixTransfer

open WordRegisterMachine WordRegisterViews

theorem six_run_transfer (base : Nat) (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State) (code : List Instruction) (a b c d e f : Nat) :
    words6 (run base (code.map (WordRegisterRenaming.instruction mapping)) state)
      (mapping a) (mapping b) (mapping c) (mapping d) (mapping e) (mapping f) =
      words6 (run base code (WordRegisterRenaming.project mapping state)) a b c d e f :=
  (six_rename mapping (run base (code.map (WordRegisterRenaming.instruction mapping)) state) a b c d e f).symm.trans
    (congrArg (fun result => words6 result a b c d e f)
      (WordRegisterRenaming.run_project base mapping mapping.injective low high state code))

theorem pair_run_transfer (base : Nat) (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State) (code : List Instruction) (a b c d e f : Nat) :
    (words6 (run base (code.map (WordRegisterRenaming.instruction mapping)) state)
      (mapping a) (mapping b) (mapping c) (mapping d) (mapping e) (mapping f),
      (run base (code.map (WordRegisterRenaming.instruction mapping)) state).carry) =
      (words6 (run base code (WordRegisterRenaming.project mapping state)) a b c d e f,
        (run base code (WordRegisterRenaming.project mapping state)).carry) := by
  congr 1
  · exact six_run_transfer base mapping low high state code a b c d e f
  · exact flag_run_transfer base mapping low high state code

end Cryptopals.WordRegisterSixTransfer
