import GF128WordTraceDivisionBitWork63
import GF128WordGCDBitWork63
import PolynomialEDFCandidateUniformCellWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFCandidateDivisionBitWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision GF128WordTrace
open GF128WordGCD GF128WordTraceLength63
open GF128WordTraceDivisionBitWork63 GF128WordGCDBitWork63
open GF128WordDivisionBitWork63

abbrev Word := GF128Bit.Word

/-- Charge the seed reduction, all trace-square divisions, and Euclidean GCD
    divisions of one executable trace-split candidate. -/
def candidateWithDivisionBitWork (state : EDFBucket)
    (power : Nat) (bit : Fin 128) : List Word × Nat :=
  let trace := traceModWithDivisionBitWork state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  let gcd := gcdWordsWithDivisionBitWork state.value trace.1
  (monicWords gcd.1, trace.2 + gcd.2)

theorem candidate_division_bit_result (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithDivisionBitWork state power bit).1 =
      traceSplitWords state.value state.nonempty state.degree power bit := by
  simp [candidateWithDivisionBitWork, traceSplitWords, monicGcdWords,
    trace_mod_division_bit_result, gcd_words_division_bit_result]

theorem candidate_division_bit_charge_le (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithDivisionBitWork state power bit).2 ≤
      (basisMonomialWords power bit).length *
        ((state.value.length + 514) * BitCap) +
      (128 * state.degree) *
        ((2 * state.value.length) *
          ((state.value.length + 514) * BitCap)) +
      state.value.length *
        (state.value.length *
          ((state.value.length + 514) * BitCap)) := by
  let trace := traceModWithDivisionBitWork state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  have traceCost := trace_mod_division_bit_charge_le state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  have traceResult := trace_mod_division_bit_result state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  have traceLength : trace.1.length ≤ state.value.length := by
    rw [traceResult]
    have short := traceModWords_length_lt state.value
      (basisMonomialWords power bit) state.nonempty (128 * state.degree)
    have trimBound := trimWords_length_le state.value
    omega
  have gcdCost := gcd_loop_division_bit_charge_le
    (trimWords trace.1).length state.value trace.1 state.value.length
    (Nat.le_refl _) traceLength
  have gcdFuel : (trimWords trace.1).length ≤ state.value.length :=
    (trimWords_length_le trace.1).trans traceLength
  have gcdTotal := gcdCost.trans (Nat.mul_le_mul_right
    (state.value.length *
      ((state.value.length + 514) * BitCap)) gcdFuel)
  change (gcdWordsWithDivisionBitWork state.value trace.1).2 ≤
    state.value.length *
      (state.value.length *
        ((state.value.length + 514) * BitCap)) at gcdTotal
  dsimp only [trace] at gcdTotal
  simp only [candidateWithDivisionBitWork]
  omega

end Cryptopals.PolynomialEDFCandidateDivisionBitWork63
