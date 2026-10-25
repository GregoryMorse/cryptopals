import P256SquareDiagonalPrograms
import P256SquareDoublePrograms

set_option autoImplicit false

/-! Complete optimized square product prefixes: all 60 internal and 64
public instructions compute the full eight-word square, with zero carry.
The same computed cross/double/diagonal mathematics serves both layouts. -/
namespace Cryptopals.P256SquareProducts

open WordRegisterMachine WordRegisterViews P256CarryLimb WordSquareCrosses WordSquareDiagonal

def internalCode : List Instruction := P256SquareCrossPrograms.internalCode ++
  P256InternalSquareProgram.double ++ P256SquareDiagonalPrograms.internalCode

def publicCode : List Instruction := P256SquareCrossPrograms.publicCode ++
  P256PublicSquareProgram.double ++ P256SquareDiagonalPrograms.publicCode

theorem internal_count : internalCode.length = 60 := by rfl
theorem public_count : publicCode.length = 64 := by rfl

theorem internal_refines (state : State) (within : bounded (words4 state 6 7 8 9)) :
    P256SquareDiagonalPrograms.internalResult (run radix internalCode state) = square (words4 state 6 7 8 9) := by
  let crossed := run radix P256SquareCrossPrograms.internalCode state
  let doubled := run radix P256InternalSquareProgram.double crossed
  have crossEq : words6 crossed 3 4 5 10 11 12 = cross (words4 state 6 7 8 9) :=
    P256SquareCrossPrograms.internal_crosses state
  have crossBound : Bounded6 (words6 crossed 3 4 5 10 11 12) :=
    (congrArg Bounded6 crossEq).mpr (cross_contract (words4 state 6 7 8 9) within).1
  have doubleEq := P256SquareDoublePrograms.internal_double crossed crossBound
  have inputEq : words4 doubled 6 7 8 9 = words4 state 6 7 8 9 :=
    (P256SquareDoublePrograms.internal_input_frame crossed).trans (P256SquareCrossPrograms.internal_input_frame state)
  have assembly := P256SquareDiagonalPrograms.internal_assembly doubled
  rw [inputEq, doubleEq.1, doubleEq.2.1, crossEq] at assembly
  rw [internalCode, run_append, run_append]
  exact assembly

theorem public_refines (state : State) (within : bounded (words4 state 15 16 17 18)) :
    P256SquareDiagonalPrograms.publicResult (run radix publicCode state) = square (words4 state 15 16 17 18) := by
  let crossed := run radix P256SquareCrossPrograms.publicCode state
  let doubled := run radix P256PublicSquareProgram.double crossed
  have crossEq : words6 crossed 5 6 7 8 9 3 = cross (words4 state 15 16 17 18) :=
    P256SquareCrossPrograms.public_crosses state
  have crossBound : Bounded6 (words6 crossed 5 6 7 8 9 3) :=
    (congrArg Bounded6 crossEq).mpr (cross_contract (words4 state 15 16 17 18) within).1
  have doubleEq := P256SquareDoublePrograms.public_double crossed crossBound
  have inputEq : words4 doubled 15 16 17 18 = words4 state 15 16 17 18 :=
    (P256SquareDoublePrograms.public_input_frame crossed).trans (P256SquareCrossPrograms.public_input_frame state)
  have assembly := P256SquareDiagonalPrograms.public_assembly doubled
  rw [inputEq, doubleEq.1, doubleEq.2.1, crossEq] at assembly
  rw [publicCode, run_append, run_append]
  exact assembly

theorem internal_contract (state : State) (within : bounded (words4 state 6 7 8 9)) :
    let result := P256SquareDiagonalPrograms.internalResult (run radix internalCode state)
    bounded result.low ∧ bounded result.high ∧ result.carry = 0 ∧
      pack result.low + radix ^ 4 * pack result.high = pack (words4 state 6 7 8 9) ^ 2 := by
  rw [internal_refines state within]
  exact square_contract (words4 state 6 7 8 9) within

theorem public_contract (state : State) (within : bounded (words4 state 15 16 17 18)) :
    let result := P256SquareDiagonalPrograms.publicResult (run radix publicCode state)
    bounded result.low ∧ bounded result.high ∧ result.carry = 0 ∧
      pack result.low + radix ^ 4 * pack result.high = pack (words4 state 15 16 17 18) ^ 2 := by
  rw [public_refines state within]
  exact square_contract (words4 state 15 16 17 18) within

end Cryptopals.P256SquareProducts
