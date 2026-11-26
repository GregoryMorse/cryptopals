import PolynomialEDFCandidateWork63
import GF128WordTraceDivisionWork63
import GF128WordGCDCellWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFCandidateCellWork63

open GF128WordEDF GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordTrace GF128WordTraceLength63
open GF128WordTraceDivisionWork63 GF128WordGCDCellWork63

abbrev Word := GF128Bit.Word

/-- Charge the seed reduction, trace squarings, and Euclidean GCD divisions
    of one executable EDF candidate. Monic normalization is outside the charge. -/
def candidateWithCells (state : EDFBucket)
    (power : Nat) (bit : Fin 128) : List Word × Nat :=
  let trace := traceModWithDivisionCells state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  let gcd := gcdWordsWithCells state.value trace.1
  (monicWords gcd.1, trace.2 + gcd.2)

theorem candidate_with_cells_result (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithCells state power bit).1 =
      traceSplitWords state.value state.nonempty state.degree power bit := by
  simp [candidateWithCells, traceSplitWords, monicGcdWords,
    trace_mod_with_division_cells_result, gcd_words_with_cells_result]

theorem candidate_with_cells_le (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithCells state power bit).2 ≤
      (basisMonomialWords power bit).length *
        (state.value.length * (basisMonomialWords power bit).length +
          2 * (basisMonomialWords power bit).length + 1) +
      (128 * state.degree) * ((2 * state.value.length) *
        (state.value.length * (2 * state.value.length) +
          4 * state.value.length + 1)) +
      state.value.length * (state.value.length *
        (state.value.length * state.value.length +
          2 * state.value.length + 1)) := by
  let trace := traceModWithDivisionCells state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  have traceCost := trace_mod_division_cells_le state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  have traceResult := trace_mod_with_division_cells_result state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  have traceLength : trace.1.length ≤ state.value.length := by
    rw [traceResult]
    have bound := traceModWords_length_lt state.value
      (basisMonomialWords power bit) state.nonempty (128 * state.degree)
    have trimBound := trimWords_length_le state.value
    omega
  have gcdCost := gcd_loop_with_cells_le (trimWords trace.1).length
    state.value trace.1 state.value.length (Nat.le_refl _) traceLength
  have fuelBound : (trimWords trace.1).length ≤ state.value.length :=
    (trimWords_length_le trace.1).trans traceLength
  have scaled := Nat.mul_le_mul_right
    (state.value.length *
      (state.value.length * state.value.length +
        2 * state.value.length + 1)) fuelBound
  have gcdBound := gcdCost.trans scaled
  change (gcdWordsWithCells state.value trace.1).2 ≤ _ at gcdBound
  change trace.2 ≤ _ at traceCost
  simpa only [candidateWithCells] using Nat.add_le_add traceCost gcdBound

end Cryptopals.PolynomialEDFCandidateCellWork63
