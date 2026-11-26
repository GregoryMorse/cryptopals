import GF128WordDivisionCellWork63

set_option autoImplicit false

namespace Cryptopals.GF128WordSquareModDivisionWork63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordTraceLength63 GF128WordDivisionSteps63
open GF128WordDivisionCellWork63

abbrev Word := GF128Bit.Word

theorem schoolbook_length_le (left right : List Word) :
    (schoolbookMultiply left right).length ≤ left.length + right.length := by
  cases left with
  | nil => simp [schoolbookMultiply]
  | cons first rest =>
      cases right with
      | nil => simp [schoolbookMultiply]
      | cons second tail =>
          have trimmed := GF128WordTraceLength63.trimWords_length_le
            (xorRows (second :: tail)
              (List.replicate ((first :: rest).length +
                (second :: tail).length - 1) 0) 0 (first :: rest))
          have sameLength := length_xorRows (second :: tail)
            (List.replicate ((first :: rest).length +
              (second :: tail).length - 1) 0) (first :: rest) 0
          simpa only [schoolbookMultiply] using
            (show (trimWords (xorRows (second :: tail)
                (List.replicate ((first :: rest).length +
                  (second :: tail).length - 1) 0) 0 (first :: rest))).length ≤
              (first :: rest).length + (second :: tail).length by
              rw [sameLength] at trimmed
              simp only [List.length_replicate] at trimmed
              omega)

theorem square_mod_division_result (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) :
    (divideWordsWithSteps (schoolbookMultiply value value) modulus nonempty).1.2 =
      squareModWords modulus value nonempty := by
  exact congrArg Prod.snd
    (divide_words_with_steps_result (schoolbookMultiply value value)
      modulus nonempty)

theorem square_mod_division_steps_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) :
    (divideWordsWithSteps (schoolbookMultiply value value) modulus nonempty).2 ≤
      2 * value.length := by
  have steps := divide_words_with_steps_le (schoolbookMultiply value value)
    modulus nonempty
  have lengthBound := schoolbook_length_le value value
  omega

theorem square_mod_division_cells_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) :
    loopCellVisits (trimWords (schoolbookMultiply value value)).length
      (trimWords modulus) nonempty (trimWords (schoolbookMultiply value value))
      (List.replicate (quotientSize (trimWords (schoolbookMultiply value value))
        (trimWords modulus)) 0) ≤
      (2 * value.length) *
        (modulus.length * (2 * value.length) + 4 * value.length + 1) := by
  have original := divide_words_cell_visits_input_le
    (schoolbookMultiply value value) modulus nonempty
  have lengthBound : (schoolbookMultiply value value).length ≤
      2 * value.length := by
    have bound := schoolbook_length_le value value
    omega
  have productBound := Nat.mul_le_mul_left modulus.length lengthBound
  have innerBound :
      modulus.length * (schoolbookMultiply value value).length +
        2 * (schoolbookMultiply value value).length + 1 ≤
      modulus.length * (2 * value.length) + 4 * value.length + 1 := by
    omega
  have firstScaled := Nat.mul_le_mul_right
    (modulus.length * (schoolbookMultiply value value).length +
      2 * (schoolbookMultiply value value).length + 1) lengthBound
  have secondScaled := Nat.mul_le_mul_left (2 * value.length) innerBound
  exact original.trans (firstScaled.trans secondScaled)

theorem square_mod_division_field_mul_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) :
    fieldMultiplicationCharge (schoolbookMultiply value value) modulus nonempty ≤
      (2 * value.length) * (modulus.length + 2) := by
  have original := field_multiplication_charge_le
    (schoolbookMultiply value value) modulus nonempty
  have bound := schoolbook_length_le value value
  have scaled := Nat.mul_le_mul_right (modulus.length + 2)
    (show (schoolbookMultiply value value).length ≤ 2 * value.length by omega)
  exact original.trans scaled

theorem square_mod_division_field_inverse_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) :
    fieldInverseCharge (schoolbookMultiply value value) modulus nonempty ≤
      4 * value.length := by
  have original := field_inverse_charge_le
    (schoolbookMultiply value value) modulus nonempty
  have bound := schoolbook_length_le value value
  omega

end Cryptopals.GF128WordSquareModDivisionWork63
