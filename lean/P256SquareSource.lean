import P256SquareReductions
import P256SquareTails

set_option autoImplicit false

/-! Complete literal square programs, including the public word loads
and stores. The output is the exact historical one-subtraction REDC
result for every bounded input, without assuming a canonical field input. -/
namespace Cryptopals.P256SquareSource

open WordRegisterMachine WordRegisterViews P256CarryLimb

def value (input : Words) : Nat :=
  WordMontgomeryReduction.select (radix ^ 4) P256MontgomeryFold.prime
    (WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4 (pack input ^ 2))

theorem internal_partition : P256InternalSquareProgram.program = P256SquareProducts.internalCode ++
    P256SquareReductions.internalCode ++ P256InternalSquareProgram.finish := by
  simpa only [P256SquareProducts.internalCode, P256SquareCrossPrograms.internalCode,
    P256SquareDiagonalPrograms.internalCode, P256SquareReductions.internalCode, List.append_assoc]
    using P256InternalSquareProgram.partition_exact

theorem public_partition : P256PublicSquareProgram.program = P256SquareProducts.publicCode ++
    P256SquareReductions.publicCode ++ P256PublicSquareProgram.finish ++ P256PublicSquareProgram.stores := by
  simpa only [P256SquareProducts.publicCode, P256SquareCrossPrograms.publicCode,
    P256SquareDiagonalPrograms.publicCode, P256SquareReductions.publicCode, List.append_assoc]
    using P256PublicSquareProgram.partition_exact

theorem public_stores (state : State) :
    words4 (run radix P256PublicSquareProgram.stores state) 19 20 21 22 = words4 state 4 5 6 7 := by
  simp [P256PublicSquareProgram.stores, run, execute, WordRegisterMachine.read, put, words4]

theorem internal_contract (state : State) (within : bounded (words4 state 6 7 8 9)) :
    let output := words4 (run radix P256InternalSquareProgram.program state) 6 7 8 9
    bounded output ∧ pack output = value (words4 state 6 7 8 9) := by
  let product := run radix P256SquareProducts.internalCode state
  let reduced := run radix P256SquareReductions.internalCode product
  let output := words4 (run radix P256InternalSquareProgram.finish reduced) 6 7 8 9
  have productLaw := P256SquareProducts.internal_contract state within
  change bounded (words4 product 2 3 4 5) ∧ bounded (words4 product 10 11 12 13) ∧ product.carry = 0 ∧
    pack (words4 product 2 3 4 5) + radix ^ 4 * pack (words4 product 10 11 12 13) =
      pack (words4 state 6 7 8 9) ^ 2 at productLaw
  have reductionLaw := P256SquareReductions.internal_contract product productLaw.1
  have highBound : bounded (words4 reduced 10 11 12 13) :=
    (congrArg bounded reductionLaw.2.2.2).mpr productLaw.2.1
  have tailLaw := P256SquareTails.internal_finish reduced reductionLaw.2.2.1 reductionLaw.1 highBound
  have source : output = P256MontgomeryFinish.reduce (words4 product 2 3 4 5) (words4 product 10 11 12 13) :=
    tailLaw.trans (congrArg₂ P256MontgomeryFinish.finish reductionLaw.2.1 reductionLaw.2.2.2)
  have result := P256MontgomeryFinish.reduce_contract (words4 product 2 3 4 5) (words4 product 10 11 12 13)
    productLaw.1 productLaw.2.1
  have outputBound : bounded output := (congrArg bounded source).mpr result.1
  have exactValue := (congrArg pack source).trans (result.2.trans
    (congrArg (fun input => WordMontgomeryReduction.select (radix ^ 4) P256MontgomeryFold.prime
      (WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4 input)) productLaw.2.2.2))
  dsimp only
  rw [internal_partition, run_append, run_append]
  exact ⟨outputBound, exactValue⟩

theorem public_contract (state : State) (within : bounded (words4 state 15 16 17 18)) :
    let output := words4 (run radix P256PublicSquareProgram.program state) 19 20 21 22
    bounded output ∧ pack output = value (words4 state 15 16 17 18) := by
  let product := run radix P256SquareProducts.publicCode state
  let reduced := run radix P256SquareReductions.publicCode product
  let output := words4 (run radix P256PublicSquareProgram.finish reduced) 4 5 6 7
  have productLaw := P256SquareProducts.public_contract state within
  change bounded (words4 product 4 5 6 7) ∧ bounded (words4 product 8 9 3 13) ∧ product.carry = 0 ∧
    pack (words4 product 4 5 6 7) + radix ^ 4 * pack (words4 product 8 9 3 13) =
      pack (words4 state 15 16 17 18) ^ 2 at productLaw
  have reductionLaw := P256SquareReductions.public_contract product productLaw.1
  have highBound : bounded (words4 reduced 8 9 3 13) :=
    (congrArg bounded reductionLaw.2.2.2.1).mpr productLaw.2.1
  have tailLaw := P256SquareTails.public_finish reduced reductionLaw.2.2.1 reductionLaw.2.2.2.2 reductionLaw.1 highBound
  have source : output = P256MontgomeryFinish.reduce (words4 product 4 5 6 7) (words4 product 8 9 3 13) :=
    tailLaw.trans (congrArg₂ P256MontgomeryFinish.finish reductionLaw.2.1 reductionLaw.2.2.2.1)
  have result := P256MontgomeryFinish.reduce_contract (words4 product 4 5 6 7) (words4 product 8 9 3 13)
    productLaw.1 productLaw.2.1
  have outputBound : bounded output := (congrArg bounded source).mpr result.1
  have exactValue := (congrArg pack source).trans (result.2.trans
    (congrArg (fun input => WordMontgomeryReduction.select (radix ^ 4) P256MontgomeryFold.prime
      (WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4 input)) productLaw.2.2.2))
  dsimp only
  rw [public_partition, run_append, run_append, run_append, public_stores]
  exact ⟨outputBound, exactValue⟩

end Cryptopals.P256SquareSource
