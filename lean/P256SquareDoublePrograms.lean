import P256SquareRenamings
import P256SquareCrossPrograms
import WordSquareDouble

set_option autoImplicit false

/-! The six-word cross-term doubling, seventh carry word and zero final
carry in both source layouts. All eight literal instructions are retained. -/
namespace Cryptopals.P256SquareDoublePrograms

open WordRegisterMachine WordRegisterViews P256CarryLimb WordSquareCrosses WordSquareDouble

theorem internal_raw (state : State) :
    let result := run radix P256InternalSquareProgram.double state
    let expected := double (words6 state 3 4 5 10 11 12)
    words6 result 3 4 5 10 11 12 = expected.1 ∧ result.registers 13 = expected.2 % radix ∧ result.carry = expected.2 / radix := by
  simp [P256InternalSquareProgram.double, double, add6, words6, run, execute,
    WordRegisterMachine.add, WordRegisterMachine.read, writeFlag, addStep]

theorem internal_double (state : State) (within : Bounded6 (words6 state 3 4 5 10 11 12)) :
    let result := run radix P256InternalSquareProgram.double state
    let expected := double (words6 state 3 4 5 10 11 12)
    words6 result 3 4 5 10 11 12 = expected.1 ∧ result.registers 13 = expected.2 ∧ result.carry = 0 := by
  have raw := internal_raw state
  have law := double_contract (words6 state 3 4 5 10 11 12) within
  have bound : (double (words6 state 3 4 5 10 11 12)).2 < radix :=
    lt_of_le_of_lt law.2.1 (by decide : 1 < radix)
  exact ⟨raw.1, raw.2.1.trans (Nat.mod_eq_of_lt bound), raw.2.2.trans (Nat.div_eq_of_lt bound)⟩

set_option maxRecDepth 4096 in
theorem public_code_renamed : P256PublicSquareProgram.double =
    P256InternalSquareProgram.double.map (WordRegisterRenaming.instruction P256SquareRenamings.doubleMap) := by rfl

theorem public_double (state : State) (within : Bounded6 (words6 state 5 6 7 8 9 3)) :
    let result := run radix P256PublicSquareProgram.double state
    let expected := double (words6 state 5 6 7 8 9 3)
    words6 result 5 6 7 8 9 3 = expected.1 ∧ result.registers 11 = expected.2 ∧ result.carry = 0 := by
  let mapping := P256SquareRenamings.doubleMap
  have projected := WordRegisterRenaming.run_project radix mapping mapping.injective (by rfl) (by rfl)
    state P256InternalSquareProgram.double
  have law := internal_double (WordRegisterRenaming.project mapping state) within
  rw [← projected] at law
  exact law

theorem internal_input_frame (state : State) :
    words4 (run radix P256InternalSquareProgram.double state) 6 7 8 9 = words4 state 6 7 8 9 :=
  four_frame radix state P256InternalSquareProgram.double 6 7 8 9 (by
    simp [P256InternalSquareProgram.double, WordRegisterFrame.writes])

theorem public_input_frame (state : State) :
    words4 (run radix P256PublicSquareProgram.double state) 15 16 17 18 = words4 state 15 16 17 18 :=
  four_frame radix state P256PublicSquareProgram.double 15 16 17 18 (by
    simp [P256PublicSquareProgram.double, WordRegisterFrame.writes])

end Cryptopals.P256SquareDoublePrograms
