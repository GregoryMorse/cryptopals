import GF128WordDivisionBitWork63
import GF128WordGCDCellWork63

set_option autoImplicit false

namespace Cryptopals.GF128WordGCDBitWork63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordTraceLength63 GF128WordDivisionBitWork63

abbrev Word := GF128Bit.Word

theorem division_bit_charge_le_cap (left right : List Word)
    (rightNonempty : trimWords right ≠ []) (cap : Nat)
    (leftBound : left.length ≤ cap) (rightBound : right.length ≤ cap) :
    (divideWordsWithBitWork left right rightNonempty).bitCharge ≤
      cap * ((cap + 514) * BitCap) := by
  have work := divide_words_bit_charge_le left right rightNonempty
  have rightCap : (right.length + 514) * BitCap ≤
      (cap + 514) * BitCap :=
    Nat.mul_le_mul_right BitCap (Nat.add_le_add_right rightBound 514)
  exact work.trans (Nat.mul_le_mul leftBound rightCap)

/-- The executable Euclidean recursion, charging its actual division calls. -/
def gcdLoopWithDivisionBitWork :
    Nat → List Word → List Word → List Word × Nat
  | 0, left, _ => (trimWords left, 0)
  | fuel + 1, left, right =>
      if rightEmpty : trimWords right = [] then (trimWords left, 0)
      else
        let division := divideWordsWithBitWork left right rightEmpty
        let later := gcdLoopWithDivisionBitWork fuel
          (trimWords right) division.remainder
        (later.1, division.bitCharge + later.2)

theorem gcd_loop_division_bit_result (fuel : Nat)
    (left right : List Word) :
    (gcdLoopWithDivisionBitWork fuel left right).1 =
      gcdLoop fuel left right := by
  induction fuel generalizing left right with
  | zero => rfl
  | succ fuel ih =>
      by_cases empty : trimWords right = []
      · simp [gcdLoopWithDivisionBitWork, gcdLoop, empty]
      · have division := divide_words_bit_result left right empty
        have remainderEq :
            (divideWordsWithBitWork left right empty).remainder =
              (divideWords left right empty).2 := congrArg Prod.snd division
        simpa only [gcdLoopWithDivisionBitWork, gcdLoop,
          empty, dite_false, remainderEq] using
            ih (trimWords right)
              (divideWordsWithBitWork left right empty).remainder

theorem gcd_loop_division_bit_charge_le (fuel : Nat)
    (left right : List Word) (cap : Nat)
    (leftBound : left.length ≤ cap) (rightBound : right.length ≤ cap) :
    (gcdLoopWithDivisionBitWork fuel left right).2 ≤
      fuel * (cap * ((cap + 514) * BitCap)) := by
  induction fuel generalizing left right with
  | zero => simp [gcdLoopWithDivisionBitWork]
  | succ fuel ih =>
      by_cases empty : trimWords right = []
      · simp [gcdLoopWithDivisionBitWork, empty]
      · have nextLeft : (trimWords right).length ≤ cap :=
          (trimWords_length_le right).trans rightBound
        have remainderEq :
            (divideWordsWithBitWork left right empty).remainder =
              (divideWords left right empty).2 :=
          congrArg Prod.snd (divide_words_bit_result left right empty)
        have nextRight :
            (divideWordsWithBitWork left right empty).remainder.length ≤ cap := by
          rw [remainderEq]
          have short := (divideWords_correct left right empty).2
          omega
        have tail := ih (trimWords right)
          (divideWordsWithBitWork left right empty).remainder
          nextLeft nextRight
        have head := division_bit_charge_le_cap left right empty cap
          leftBound rightBound
        simp only [gcdLoopWithDivisionBitWork, empty, dite_false]
        rw [Nat.succ_mul]
        omega

def gcdWordsWithDivisionBitWork (left right : List Word) : List Word × Nat :=
  gcdLoopWithDivisionBitWork (trimWords right).length left right

theorem gcd_words_division_bit_result (left right : List Word) :
    (gcdWordsWithDivisionBitWork left right).1 = gcdWords left right := by
  exact gcd_loop_division_bit_result _ left right

theorem gcd_words_division_bit_charge_le (left right : List Word) :
    (gcdWordsWithDivisionBitWork left right).2 ≤
      right.length *
        (max left.length right.length *
          ((max left.length right.length + 514) * BitCap)) := by
  have work := gcd_loop_division_bit_charge_le
    (trimWords right).length left right
    (max left.length right.length)
    (Nat.le_max_left _ _) (Nat.le_max_right _ _)
  have width := trimWords_length_le right
  exact work.trans (Nat.mul_le_mul_right
    (max left.length right.length *
      ((max left.length right.length + 514) * BitCap)) width)

end Cryptopals.GF128WordGCDBitWork63
