import PolynomialEDFCandidateCellWork63
import GF128WordMonicWork63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFCandidateMonicWork63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordTrace GF128WordTraceLength63
open GF128WordTraceDivisionWork63 GF128WordGCDCellWork63
open GF128WordMonicWork63 PolynomialEDFCandidateCellWork63
open GF128WordEDF

abbrev Word := GF128Bit.Word

theorem gcd_loop_length_le (fuel : Nat) (left right : List Word)
    (cap : Nat) (leftBound : left.length ≤ cap)
    (rightBound : right.length ≤ cap) :
    (gcdLoop fuel left right).length ≤ cap := by
  induction fuel generalizing left right with
  | zero =>
      simpa only [gcdLoop] using
        (trimWords_length_le left).trans leftBound
  | succ fuel ih =>
      by_cases empty : trimWords right = []
      · simpa only [gcdLoop, empty, dite_true] using
          (trimWords_length_le left).trans leftBound
      · have nextLeft : (trimWords right).length ≤ cap :=
          (trimWords_length_le right).trans rightBound
        have nextRight : (divideWords left right empty).2.length ≤ cap := by
          have short := (divideWords_correct left right empty).2
          omega
        simpa only [gcdLoop, empty, dite_false] using
          ih (trimWords right) (divideWords left right empty).2
            nextLeft nextRight

structure CandidateMonicWork where
  result : List Word
  divisionCells : Nat
  normalizationCells : Nat
  normalizationFieldMultiplications : Nat
  normalizationFieldInversions : Nat

def candidateWithMonicWork (state : EDFBucket)
    (power : Nat) (bit : Fin 128) : CandidateMonicWork :=
  let trace := traceModWithDivisionCells state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  let gcd := gcdWordsWithCells state.value trace.1
  let monic := monicWordsWithWork gcd.1
  ⟨monic.result, trace.2 + gcd.2, monic.cells,
    monic.fieldMultiplications, monic.fieldInversions⟩

theorem candidate_monic_result (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithMonicWork state power bit).result =
      traceSplitWords state.value state.nonempty state.degree power bit := by
  simpa [candidateWithMonicWork, candidateWithCells, monic_work_result]
    using candidate_with_cells_result state power bit

theorem candidate_monic_division_cells (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithMonicWork state power bit).divisionCells =
      (candidateWithCells state power bit).2 := rfl

theorem candidate_gcd_length_le (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    let trace := traceModWithDivisionCells state.value
      (basisMonomialWords power bit) state.nonempty (128 * state.degree)
    (gcdWordsWithCells state.value trace.1).1.length ≤ state.value.length := by
  let trace := traceModWithDivisionCells state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  have traceResult := trace_mod_with_division_cells_result state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  have traceShort := traceModWords_length_lt state.value
    (basisMonomialWords power bit) state.nonempty (128 * state.degree)
  have trimBound := trimWords_length_le state.value
  have traceBound : trace.1.length ≤ state.value.length := by
    rw [traceResult]
    omega
  have gcdBound := gcd_loop_length_le (trimWords trace.1).length
    state.value trace.1 state.value.length (Nat.le_refl _) traceBound
  change (gcdWords state.value trace.1).length ≤ state.value.length at gcdBound
  change (gcdWordsWithCells state.value trace.1).1.length ≤ state.value.length
  rw [gcd_words_with_cells_result]
  exact gcdBound

theorem candidate_monic_cells_le (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithMonicWork state power bit).normalizationCells ≤
      4 * state.value.length := by
  have lengthBound := candidate_gcd_length_le state power bit
  have cost := monic_work_cells_le
    (gcdWordsWithCells state.value
      (traceModWithDivisionCells state.value
        (basisMonomialWords power bit) state.nonempty
        (128 * state.degree)).1).1
  have scaled := Nat.mul_le_mul_left 4 lengthBound
  exact cost.trans scaled

theorem candidate_monic_field_mul_le (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithMonicWork state power bit).normalizationFieldMultiplications ≤
      state.value.length := by
  have lengthBound := candidate_gcd_length_le state power bit
  have cost := monic_work_field_mul_le
    (gcdWordsWithCells state.value
      (traceModWithDivisionCells state.value
        (basisMonomialWords power bit) state.nonempty
        (128 * state.degree)).1).1
  exact cost.trans lengthBound

theorem candidate_monic_field_inverse_le (state : EDFBucket)
    (power : Nat) (bit : Fin 128) :
    (candidateWithMonicWork state power bit).normalizationFieldInversions ≤
      1 :=
  monic_work_field_inverse_le _

end Cryptopals.PolynomialEDFCandidateMonicWork63
