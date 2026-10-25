import P256InternalMulFolds

set_option autoImplicit false

/-! Complete composition of the four source rotations. The final carry is
proved zero, which is the incoming flag needed by the following ADC chain. -/
namespace Cryptopals.P256InternalMulReduction

open WordRegisterMachine P256CarryLimb P256InternalMulFolds

def code : List Instruction := P256InternalMulProgram.fold0 ++ P256InternalMulProgram.fold1 ++
  P256InternalMulProgram.fold2 ++ P256InternalMulProgram.fold3

theorem instruction_count : code.length = 40 := by rfl

theorem four_steps {Value : Type} (next : Value → Value) (a b c d e : Value)
    (h0 : b = next a) (h1 : c = next b) (h2 : d = next c) (h3 : e = next d) :
    e = WordStateIteration.iterate next 4 a := by
  rw [h3, h2, h1, h0]
  rfl

theorem source_contract (state : State) (within : bounded (words state 2 3 4 5)) :
    let result := run radix code state
    bounded (words result 2 3 4 5) ∧
      words result 2 3 4 5 = P256MontgomeryFold.loop 4 (words state 2 3 4 5) ∧
      result.carry = 0 ∧ words result 6 7 8 9 = words state 6 7 8 9 := by
  let s1 := run radix P256InternalMulProgram.fold0 state
  let s2 := run radix P256InternalMulProgram.fold1 s1
  let s3 := run radix P256InternalMulProgram.fold2 s2
  let s4 := run radix P256InternalMulProgram.fold3 s3
  have h0 := fold0_exact state
  have h1 := fold1_exact s1
  have h2 := fold2_exact s2
  have h3 := fold3_exact s3
  have w0 := congrArg Prod.fst h0.1
  have w1 := congrArg Prod.fst h1.1
  have w2 := congrArg Prod.fst h2.1
  have w3 := congrArg Prod.fst h3.1
  have b1 : bounded (words s1 3 4 5 2) := (congrArg bounded w0).mpr (P256MontgomeryFold.fold_contract _ within).1
  have b2 : bounded (words s2 4 5 2 3) := (congrArg bounded w1).mpr (P256MontgomeryFold.fold_contract _ b1).1
  have b3 : bounded (words s3 5 2 3 4) := (congrArg bounded w2).mpr (P256MontgomeryFold.fold_contract _ b2).1
  have b4 : bounded (words s4 2 3 4 5) := (congrArg bounded w3).mpr (P256MontgomeryFold.fold_contract _ b3).1
  have zero : s4.carry = 0 := (congrArg Prod.snd h3.1).trans (P256MontgomeryFold.fold_contract _ b3).2.1
  have complete := four_steps (fun input => (P256MontgomeryFold.fold input).1)
    (words state 2 3 4 5) (words s1 3 4 5 2) (words s2 4 5 2 3) (words s3 5 2 3 4) (words s4 2 3 4 5)
    w0 w1 w2 w3
  have high := h3.2.trans (h2.2.trans (h1.2.trans h0.2))
  dsimp only
  rw [code, run_append, run_append, run_append]
  change bounded (words s4 2 3 4 5) ∧ words s4 2 3 4 5 =
    P256MontgomeryFold.loop 4 (words state 2 3 4 5) ∧ s4.carry = 0 ∧
      words s4 6 7 8 9 = words state 6 7 8 9
  exact ⟨b4, complete, zero, high⟩

end Cryptopals.P256InternalMulReduction
