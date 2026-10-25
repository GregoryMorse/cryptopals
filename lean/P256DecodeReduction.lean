import P256DecodeFolds
import P256InternalMulReduction

set_option autoImplicit false

/-! Complete decoder reduction, including each reached zero-register
precondition, all four rotating results and the final zero carry. -/
namespace Cryptopals.P256DecodeReduction

open WordRegisterMachine WordRegisterViews P256CarryLimb

def step0 : List Instruction := P256DecodeProgram.fold0 ++ P256DecodeProgram.clear0
def step1 : List Instruction := P256DecodeProgram.fold1 ++ P256DecodeProgram.clear1
def step2 : List Instruction := P256DecodeProgram.fold2 ++ P256DecodeProgram.clear2
def code : List Instruction := step0 ++ step1 ++ step2 ++ P256DecodeProgram.fold3

theorem step0_exact (state : State) (zero : state.registers 8 = 0) :
    let result := run radix step0 state
    words4 result 5 6 7 8 = (P256MontgomeryFold.fold (words4 state 4 5 6 7)).1 ∧ result.registers 9 = 0 := by
  have folded := P256DecodeFolds.fold0_exact state zero
  have cleared := P256DecodeFolds.clear0_exact (run radix P256DecodeProgram.fold0 state)
  dsimp only
  rw [step0, run_append]
  exact ⟨cleared.1.trans (congrArg Prod.fst folded), cleared.2⟩

theorem step1_exact (state : State) (zero : state.registers 9 = 0) :
    let result := run radix step1 state
    words4 result 6 7 8 9 = (P256MontgomeryFold.fold (words4 state 5 6 7 8)).1 ∧ result.registers 4 = 0 := by
  have folded := P256DecodeFolds.fold1_exact state zero
  have cleared := P256DecodeFolds.clear1_exact (run radix P256DecodeProgram.fold1 state)
  dsimp only
  rw [step1, run_append]
  exact ⟨cleared.1.trans (congrArg Prod.fst folded), cleared.2⟩

theorem step2_exact (state : State) (zero : state.registers 4 = 0) :
    let result := run radix step2 state
    words4 result 7 8 9 4 = (P256MontgomeryFold.fold (words4 state 6 7 8 9)).1 ∧ result.registers 5 = 0 := by
  have folded := P256DecodeFolds.fold2_exact state zero
  have cleared := P256DecodeFolds.clear2_exact (run radix P256DecodeProgram.fold2 state)
  dsimp only
  rw [step2, run_append]
  exact ⟨cleared.1.trans (congrArg Prod.fst folded), cleared.2⟩

theorem source_contract (state : State) (within : bounded (words4 state 4 5 6 7)) (zero : state.registers 8 = 0) :
    let result := run radix code state
    bounded (words4 result 8 9 4 5) ∧ words4 result 8 9 4 5 = P256MontgomeryFold.loop 4 (words4 state 4 5 6 7) ∧
      result.carry = 0 := by
  let s1 := run radix step0 state
  let s2 := run radix step1 s1
  let s3 := run radix step2 s2
  let s4 := run radix P256DecodeProgram.fold3 s3
  have h0 := step0_exact state zero
  have h1 := step1_exact s1 h0.2
  have h2 := step2_exact s2 h1.2
  have h3 := P256DecodeFolds.fold3_exact s3 h2.2
  have w3 := congrArg Prod.fst h3
  have b1 : bounded (words4 s1 5 6 7 8) := (congrArg bounded h0.1).mpr (P256MontgomeryFold.fold_contract _ within).1
  have b2 : bounded (words4 s2 6 7 8 9) := (congrArg bounded h1.1).mpr (P256MontgomeryFold.fold_contract _ b1).1
  have b3 : bounded (words4 s3 7 8 9 4) := (congrArg bounded h2.1).mpr (P256MontgomeryFold.fold_contract _ b2).1
  have b4 : bounded (words4 s4 8 9 4 5) := (congrArg bounded w3).mpr (P256MontgomeryFold.fold_contract _ b3).1
  have carry : s4.carry = 0 := (congrArg Prod.snd h3).trans (P256MontgomeryFold.fold_contract _ b3).2.1
  have all := P256InternalMulReduction.four_steps (fun input => (P256MontgomeryFold.fold input).1)
    (words4 state 4 5 6 7) (words4 s1 5 6 7 8) (words4 s2 6 7 8 9) (words4 s3 7 8 9 4) (words4 s4 8 9 4 5)
    h0.1 h1.1 h2.1 w3
  dsimp only
  rw [code, run_append, run_append, run_append]
  exact ⟨b4, all, carry⟩

end Cryptopals.P256DecodeReduction
