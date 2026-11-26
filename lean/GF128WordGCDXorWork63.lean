import GF128WordDivisionSteps63
import GF128WordGCD

set_option autoImplicit false

/-! Count coefficient XOR calls made by the manual polynomial divisions in
Euclid's GCD loop. The source result is preserved by the counted loop. -/
namespace Cryptopals.GF128WordGCDXorWork63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordTraceLength63 GF128WordDivisionSteps63

abbrev Word := GF128Bit.Word

def divisionXorCalls (left right : List Word)
    (rightNonempty : trimWords right ≠ []) : Nat :=
  (divideWordsWithSteps left right rightNonempty).2 *
    ((trimWords right).length + 1)

def divisionXorCap (width : Nat) : Nat :=
  width * (width + 1)

theorem division_xor_calls_le_cap (left right : List Word)
    (rightNonempty : trimWords right ≠ []) (cap : Nat)
    (leftBound : left.length ≤ cap) (rightBound : right.length ≤ cap) :
    divisionXorCalls left right rightNonempty ≤ divisionXorCap cap := by
  have steps := divide_words_with_steps_le left right rightNonempty
  have rightLength := GF128WordTraceLength63.trimWords_length_le right
  have source : divisionXorCalls left right rightNonempty ≤
      left.length * (right.length + 1) := by
    exact Nat.mul_le_mul steps (Nat.add_le_add_right rightLength 1)
  have plus := Nat.add_le_add_right rightBound 1
  exact source.trans (by
    simpa only [divisionXorCap] using Nat.mul_le_mul leftBound plus)

def gcdLoopWithXors : Nat → List Word → List Word → List Word × Nat
  | 0, left, _ => (trimWords left, 0)
  | fuel + 1, left, right =>
      if rightEmpty : trimWords right = [] then (trimWords left, 0)
      else
        let result := divideWordsWithSteps left right rightEmpty
        let later := gcdLoopWithXors fuel (trimWords right) result.1.2
        (later.1, divisionXorCalls left right rightEmpty + later.2)

theorem gcd_loop_with_xors_result (fuel : Nat) (left right : List Word) :
    (gcdLoopWithXors fuel left right).1 = gcdLoop fuel left right := by
  induction fuel generalizing left right with
  | zero => rfl
  | succ fuel ih =>
      by_cases empty : trimWords right = []
      · simp [gcdLoopWithXors, gcdLoop, empty]
      · simpa only [gcdLoopWithXors, gcdLoop, empty, dite_false,
          divide_words_with_steps_result] using
          ih (trimWords right) (divideWords left right empty).2

theorem gcd_loop_with_xors_le (fuel : Nat) (left right : List Word)
    (cap : Nat) (leftBound : left.length ≤ cap)
    (rightBound : right.length ≤ cap) :
    (gcdLoopWithXors fuel left right).2 ≤
      fuel * divisionXorCap cap := by
  induction fuel generalizing left right with
  | zero => simp [gcdLoopWithXors]
  | succ fuel ih =>
      by_cases empty : trimWords right = []
      · simp [gcdLoopWithXors, empty]
      · have nextLeft : (trimWords right).length ≤ cap :=
          (trimWords_length_le right).trans rightBound
        have nextRight : (divideWordsWithSteps left right empty).1.2.length ≤ cap := by
          rw [divide_words_with_steps_result]
          have short := (divideWords_correct left right empty).2
          omega
        have tail := ih (trimWords right)
          (divideWordsWithSteps left right empty).1.2 nextLeft nextRight
        have head := division_xor_calls_le_cap left right empty cap
          leftBound rightBound
        simp only [gcdLoopWithXors, empty, dite_false]
        rw [Nat.succ_mul]
        omega

def gcdWordsWithXors (left right : List Word) : List Word × Nat :=
  gcdLoopWithXors (trimWords right).length left right

theorem gcd_words_with_xors_result (left right : List Word) :
    (gcdWordsWithXors left right).1 = gcdWords left right :=
  gcd_loop_with_xors_result _ left right

theorem gcd_words_with_xors_le (left right : List Word) :
    (gcdWordsWithXors left right).2 ≤
      right.length * divisionXorCap (max left.length right.length) := by
  have original := gcd_loop_with_xors_le (trimWords right).length left right
    (max left.length right.length) (Nat.le_max_left _ _) (Nat.le_max_right _ _)
  have scaled := Nat.mul_le_mul_right
    (divisionXorCap (max left.length right.length)) (trimWords_length_le right)
  exact original.trans scaled

end Cryptopals.GF128WordGCDXorWork63
