import GF128WordDivisionCellWork63
import GF128WordGCD

set_option autoImplicit false

namespace Cryptopals.GF128WordGCDCellWork63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordTraceLength63 GF128WordDivisionCellWork63

abbrev Word := GF128Bit.Word

/-- Coefficient-list visits charged by one Euclidean division. -/
def divisionCells (left right : List Word)
    (rightNonempty : trimWords right ≠ []) : Nat :=
  loopCellVisits (trimWords left).length (trimWords right) rightNonempty
    (trimWords left)
    (List.replicate (quotientSize (trimWords left) (trimWords right)) 0)

theorem division_cells_le (left right : List Word)
    (rightNonempty : trimWords right ≠ []) (cap : Nat)
    (leftBound : left.length ≤ cap) (rightBound : right.length ≤ cap) :
    divisionCells left right rightNonempty ≤
      cap * (cap * cap + 2 * cap + 1) := by
  have original := divide_words_cell_visits_input_le left right rightNonempty
  have firstProduct : right.length * left.length ≤ cap * cap := by
    calc
      _ ≤ cap * left.length := Nat.mul_le_mul_right _ rightBound
      _ ≤ cap * cap := Nat.mul_le_mul_left _ leftBound
  have innerBound :
      right.length * left.length + 2 * left.length + 1 ≤
        cap * cap + 2 * cap + 1 := by omega
  have firstScaled := Nat.mul_le_mul_right
    (right.length * left.length + 2 * left.length + 1) leftBound
  have secondScaled := Nat.mul_le_mul_left cap innerBound
  exact original.trans (firstScaled.trans secondScaled)

/-- The same Euclidean recursion as `gcdLoop`, with a division-cell charge. -/
def gcdLoopWithCells : Nat → List Word → List Word → List Word × Nat
  | 0, left, _ => (trimWords left, 0)
  | fuel + 1, left, right =>
      if rightEmpty : trimWords right = [] then (trimWords left, 0)
      else
        let result := divideWords left right rightEmpty
        let later := gcdLoopWithCells fuel (trimWords right) result.2
        (later.1, divisionCells left right rightEmpty + later.2)

theorem gcd_loop_with_cells_result (fuel : Nat) (left right : List Word) :
    (gcdLoopWithCells fuel left right).1 = gcdLoop fuel left right := by
  induction fuel generalizing left right with
  | zero => rfl
  | succ fuel ih =>
      by_cases empty : trimWords right = []
      · simp [gcdLoopWithCells, gcdLoop, empty]
      · simpa only [gcdLoopWithCells, gcdLoop, empty, dite_false] using
          ih (trimWords right) (divideWords left right empty).2

theorem gcd_loop_with_cells_le (fuel : Nat) (left right : List Word)
    (cap : Nat) (leftBound : left.length ≤ cap)
    (rightBound : right.length ≤ cap) :
    (gcdLoopWithCells fuel left right).2 ≤
      fuel * (cap * (cap * cap + 2 * cap + 1)) := by
  induction fuel generalizing left right with
  | zero => simp [gcdLoopWithCells]
  | succ fuel ih =>
      by_cases empty : trimWords right = []
      · simp [gcdLoopWithCells, empty]
      · have nextLeft : (trimWords right).length ≤ cap :=
          (trimWords_length_le right).trans rightBound
        have nextRight : (divideWords left right empty).2.length ≤ cap := by
          have short := (divideWords_correct left right empty).2
          omega
        have tail := ih (trimWords right) (divideWords left right empty).2
          nextLeft nextRight
        have head := division_cells_le left right empty cap leftBound rightBound
        simp only [gcdLoopWithCells, empty, dite_false]
        rw [Nat.succ_mul]
        omega

def gcdWordsWithCells (left right : List Word) : List Word × Nat :=
  gcdLoopWithCells (trimWords right).length left right

theorem gcd_words_with_cells_result (left right : List Word) :
    (gcdWordsWithCells left right).1 = gcdWords left right :=
  gcd_loop_with_cells_result _ left right

theorem gcd_words_with_cells_le (left right : List Word) :
    (gcdWordsWithCells left right).2 ≤
      right.length * (max left.length right.length *
        (max left.length right.length * max left.length right.length +
          2 * max left.length right.length + 1)) := by
  have original := gcd_loop_with_cells_le (trimWords right).length left right
    (max left.length right.length) (Nat.le_max_left _ _) (Nat.le_max_right _ _)
  have scaled := Nat.mul_le_mul_right
    (max left.length right.length *
      (max left.length right.length * max left.length right.length +
        2 * max left.length right.length + 1))
    (trimWords_length_le right)
  exact original.trans scaled

end Cryptopals.GF128WordGCDCellWork63
