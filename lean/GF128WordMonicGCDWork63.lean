import GF128WordGCDCellWork63
import GF128WordMonicWork63

set_option autoImplicit false

namespace Cryptopals.GF128WordMonicGCDWork63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordTraceLength63 GF128WordGCDCellWork63
open GF128WordMonicWork63

abbrev Word := GF128Bit.Word

theorem gcd_loop_result_length_le (fuel : Nat) (left right : List Word)
    (width : Nat) (leftBound : left.length ≤ width)
    (rightBound : right.length ≤ width) :
    (gcdLoopWithCells fuel left right).1.length ≤ width := by
  induction fuel generalizing left right with
  | zero =>
      simp only [gcdLoopWithCells]
      exact (trimWords_length_le left).trans leftBound
  | succ fuel ih =>
      by_cases empty : trimWords right = []
      · simp only [gcdLoopWithCells, empty, dite_true]
        exact (trimWords_length_le left).trans leftBound
      · have nextLeft : (trimWords right).length ≤ width :=
          (trimWords_length_le right).trans rightBound
        have nextRight : (divideWords left right empty).2.length ≤ width := by
          have short := (divideWords_correct left right empty).2
          omega
        have later := ih (trimWords right) (divideWords left right empty).2
          nextLeft nextRight
        simpa only [gcdLoopWithCells, empty, dite_false] using later

theorem gcd_words_result_length_le (left right : List Word) :
    (gcdWordsWithCells left right).1.length ≤
      max left.length right.length := by
  exact gcd_loop_result_length_le (trimWords right).length left right
    (max left.length right.length) (Nat.le_max_left _ _) (Nat.le_max_right _ _)

/-- Compose the counted Euclidean recursion with the executable monic
    normalization. The result is the actual `monicGcdWords` value. -/
def monicGcdWithWork (left right : List Word) : MonicWork :=
  let gcd := gcdWordsWithCells left right
  let normalized := monicWordsWithWork gcd.1
  { normalized with cells := gcd.2 + normalized.cells }

theorem monic_gcd_with_work_result (left right : List Word) :
    (monicGcdWithWork left right).result = monicGcdWords left right := by
  simp only [monicGcdWithWork, monic_work_result,
    gcd_words_with_cells_result, monicGcdWords]

theorem monic_gcd_cells_le (left right : List Word) (width : Nat)
    (leftBound : left.length ≤ width) (rightBound : right.length ≤ width) :
    (monicGcdWithWork left right).cells ≤
      width * (width * (width * width + 2 * width + 1)) +
        4 * width := by
  have maxBound : max left.length right.length ≤ width :=
    max_le leftBound rightBound
  have euclid := gcd_words_with_cells_le left right
  have euclidCap : (gcdWordsWithCells left right).2 ≤
      width * (width * (width * width + 2 * width + 1)) :=
    euclid.trans (by gcongr)
  have gcdLength := gcd_words_result_length_le left right
  have normalized := monic_work_cells_le (gcdWordsWithCells left right).1
  unfold monicGcdWithWork
  dsimp only []
  omega

theorem monic_gcd_field_multiplications_le (left right : List Word)
    (width : Nat) (leftBound : left.length ≤ width)
    (rightBound : right.length ≤ width) :
    (monicGcdWithWork left right).fieldMultiplications ≤ width := by
  have maxBound : max left.length right.length ≤ width :=
    max_le leftBound rightBound
  have gcdLength := gcd_words_result_length_le left right
  have normalized := monic_work_field_mul_le (gcdWordsWithCells left right).1
  unfold monicGcdWithWork
  dsimp only []
  omega

theorem monic_gcd_field_inversions_le (left right : List Word) :
    (monicGcdWithWork left right).fieldInversions ≤ 1 := by
  simpa only [monicGcdWithWork] using
    monic_work_field_inverse_le (gcdWordsWithCells left right).1

end Cryptopals.GF128WordMonicGCDWork63
