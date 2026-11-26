import SquareFreeMonicGCDWork63
import GF128WordDivisionCellWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreeYunDivisionWork63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordSquareFree GF128WordTraceLength63
open GF128WordMonicWork63 GF128WordMonicGCDWork63
open GF128WordGCDCellWork63
open GF128WordDivisionCellWork63 SquareFreeSource63
open SquareFreeYunGcdCellWork63

theorem monic_words_length_le (value : List GF128Bit.Word) :
    (monicWords value).length ≤ value.length := by
  by_cases empty : trimWords value = []
  · simp [monicWords, empty]
  · have trimmed := trimWords_length_le value
    have scaled := trimWords_length_le
      (scaleWords (GF128Power.inverseWord
        ((trimWords value).getLast empty)) (trimWords value))
    rw [scale_words_length] at scaled
    simpa only [monicWords, empty, dite_false] using
      scaled.trans trimmed

theorem shared_words_length_le (left right : List GF128Bit.Word) :
    (sharedWords left right).length ≤ max left.length right.length := by
  have gcdLength := gcd_words_result_length_le left right
  rw [gcd_words_with_cells_result] at gcdLength
  exact (monic_words_length_le (gcdWords left right)).trans gcdLength

/-- The same two dividend/divisor pairs used by `yunLayer` and `yunStep`. -/
def layerCells (state : YunSource63.State) : Nat :=
  let left := state.algebra.remaining
  let divisor := sharedWords left state.algebra.repeated
  let nonempty := sharedWords_trim_nonempty left state.algebra.repeated
    state.algebra.remainingNonempty
  loopCellVisits (trimWords left).length (trimWords divisor)
    nonempty (trimWords left)
    (List.replicate (quotientSize (trimWords left) (trimWords divisor)) 0)

def repeatedCells (state : YunSource63.State) : Nat :=
  let left := state.algebra.remaining
  let right := state.algebra.repeated
  let divisor := sharedWords left right
  let nonempty := sharedWords_trim_nonempty left right
    state.algebra.remainingNonempty
  loopCellVisits (trimWords right).length (trimWords divisor)
    nonempty (trimWords right)
    (List.replicate (quotientSize (trimWords right) (trimWords divisor)) 0)

def divisionCells (state : YunSource63.State) : Nat :=
  layerCells state + repeatedCells state

def divisionMultiplications (state : YunSource63.State) : Nat :=
  let left := state.algebra.remaining
  let right := state.algebra.repeated
  let divisor := sharedWords left right
  let nonempty := sharedWords_trim_nonempty left right
    state.algebra.remainingNonempty
  fieldMultiplicationCharge left divisor nonempty +
    fieldMultiplicationCharge right divisor nonempty

def divisionInversions (state : YunSource63.State) : Nat :=
  let left := state.algebra.remaining
  let right := state.algebra.repeated
  let divisor := sharedWords left right
  let nonempty := sharedWords_trim_nonempty left right
    state.algebra.remainingNonempty
  fieldInverseCharge left divisor nonempty +
    fieldInverseCharge right divisor nonempty

theorem division_quotients_are_source (state : YunSource63.State) :
    (divideWords state.algebra.remaining
      (sharedWords state.algebra.remaining state.algebra.repeated)
      (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)).1 =
        yunLayer state.algebra ∧
    (divideWords state.algebra.repeated
      (sharedWords state.algebra.remaining state.algebra.repeated)
      (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)).1 =
        (YunSource63.step state).algebra.repeated := by
  exact ⟨rfl, rfl⟩

def divisionCellCap (width : Nat) : Nat :=
  2 * width * (width * width + 2 * width + 1)

theorem division_cells_le (state : YunSource63.State) (width : Nat)
    (bounded : YunSource63.measure state ≤ width) :
    divisionCells state ≤ divisionCellCap width := by
  have leftBound := (remaining_length_le_measure state).trans bounded
  have rightBound := (repeated_length_le_measure state).trans bounded
  have divisorBound :
      (sharedWords state.algebra.remaining state.algebra.repeated).length ≤ width :=
    (shared_words_length_le _ _).trans (max_le leftBound rightBound)
  have layer := divide_words_cell_visits_input_le
    state.algebra.remaining
    (sharedWords state.algebra.remaining state.algebra.repeated)
    (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)
  have repeated := divide_words_cell_visits_input_le
    state.algebra.repeated
    (sharedWords state.algebra.remaining state.algebra.repeated)
    (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)
  have layerBound : layerCells state ≤
      width * (width * width + 2 * width + 1) := by
    exact layer.trans (by gcongr)
  have repeatedBound : repeatedCells state ≤
      width * (width * width + 2 * width + 1) := by
    exact repeated.trans (by gcongr)
  calc
    divisionCells state = layerCells state + repeatedCells state := rfl
    _ ≤ width * (width * width + 2 * width + 1) +
        width * (width * width + 2 * width + 1) :=
          Nat.add_le_add layerBound repeatedBound
    _ = divisionCellCap width := by unfold divisionCellCap; ring

theorem division_multiplications_le (state : YunSource63.State)
    (width : Nat) (bounded : YunSource63.measure state ≤ width) :
    divisionMultiplications state ≤ 2 * width * (width + 2) := by
  have leftBound := (remaining_length_le_measure state).trans bounded
  have rightBound := (repeated_length_le_measure state).trans bounded
  have divisorBound :
      (sharedWords state.algebra.remaining state.algebra.repeated).length ≤ width :=
    (shared_words_length_le _ _).trans (max_le leftBound rightBound)
  have layer := field_multiplication_charge_le
    state.algebra.remaining
    (sharedWords state.algebra.remaining state.algebra.repeated)
    (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)
  have repeated := field_multiplication_charge_le
    state.algebra.repeated
    (sharedWords state.algebra.remaining state.algebra.repeated)
    (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)
  have layerBound : fieldMultiplicationCharge state.algebra.remaining
      (sharedWords state.algebra.remaining state.algebra.repeated)
      (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty) ≤
      width * (width + 2) := layer.trans (by gcongr)
  have repeatedBound : fieldMultiplicationCharge state.algebra.repeated
      (sharedWords state.algebra.remaining state.algebra.repeated)
      (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty) ≤
      width * (width + 2) := repeated.trans (by gcongr)
  calc
    divisionMultiplications state =
        fieldMultiplicationCharge state.algebra.remaining
          (sharedWords state.algebra.remaining state.algebra.repeated)
          (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty) +
        fieldMultiplicationCharge state.algebra.repeated
          (sharedWords state.algebra.remaining state.algebra.repeated)
          (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty) := rfl
    _ ≤ width * (width + 2) + width * (width + 2) :=
      Nat.add_le_add layerBound repeatedBound
    _ = 2 * width * (width + 2) := by ring

theorem division_inversions_le (state : YunSource63.State)
    (width : Nat) (bounded : YunSource63.measure state ≤ width) :
    divisionInversions state ≤ 4 * width := by
  have leftBound := (remaining_length_le_measure state).trans bounded
  have rightBound := (repeated_length_le_measure state).trans bounded
  have layer := field_inverse_charge_le
    state.algebra.remaining
    (sharedWords state.algebra.remaining state.algebra.repeated)
    (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)
  have repeated := field_inverse_charge_le
    state.algebra.repeated
    (sharedWords state.algebra.remaining state.algebra.repeated)
    (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)
  calc
    divisionInversions state =
        fieldInverseCharge state.algebra.remaining
          (sharedWords state.algebra.remaining state.algebra.repeated)
          (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty) +
        fieldInverseCharge state.algebra.repeated
          (sharedWords state.algebra.remaining state.algebra.repeated)
          (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty) := rfl
    _ ≤ 2 * state.algebra.remaining.length +
        2 * state.algebra.repeated.length := Nat.add_le_add layer repeated
    _ ≤ 2 * width + 2 * width :=
      Nat.add_le_add (Nat.mul_le_mul_left 2 leftBound)
        (Nat.mul_le_mul_left 2 rightBound)
    _ = 4 * width := by ring

end Cryptopals.SquareFreeYunDivisionWork63
