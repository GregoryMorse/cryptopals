import GF128WordSchoolbookWork63
import GF128WordTraceLength63

set_option autoImplicit false

namespace Cryptopals.GF128WordSquareSchoolbookWork63

open GF128WordPolynomial GF128WordDivision GF128WordTraceLength63
open GF128WordSchoolbookWork63

abbrev Word := GF128Bit.Word

def squareCellCap (width : Nat) : Nat :=
  4 * width + width + width * width +
    width * width * (2 * width)

theorem square_cell_cap_mono (left right : Nat) (bound : left ≤ right) :
    squareCellCap left ≤ squareCellCap right := by
  unfold squareCellCap
  gcongr

theorem square_work_result (value : List Word) :
    (schoolbookWithWork value value).result =
      schoolbookMultiply value value :=
  schoolbook_work_result value value

theorem square_work_cells_le_length (value : List Word) :
    (schoolbookWithWork value value).cells ≤
      squareCellCap value.length := by
  have original := schoolbook_work_cells_le value value
  have widthBound : value.length + value.length - 1 ≤
      2 * value.length := by omega
  have productBound := Nat.mul_le_mul_left
    (value.length * value.length) widthBound
  unfold squareCellCap
  omega

theorem square_work_cells_le_modulus (modulus value : List Word)
    (valueBound : value.length < (trimWords modulus).length) :
    (schoolbookWithWork value value).cells ≤
      squareCellCap modulus.length := by
  have trimBound := trimWords_length_le modulus
  have widthBound : value.length ≤ modulus.length := by omega
  exact (square_work_cells_le_length value).trans
    (square_cell_cap_mono _ _ widthBound)

theorem square_work_field_mul_le_modulus (modulus value : List Word)
    (valueBound : value.length < (trimWords modulus).length) :
    (schoolbookWithWork value value).fieldMultiplications ≤
      modulus.length * modulus.length := by
  have raw := schoolbook_work_field_mul_le value value
  have trimBound := trimWords_length_le modulus
  have widthBound : value.length ≤ modulus.length := by omega
  exact raw.trans (Nat.mul_le_mul widthBound widthBound)

theorem square_work_xor_le_modulus (modulus value : List Word)
    (valueBound : value.length < (trimWords modulus).length) :
    (schoolbookWithWork value value).coefficientXors ≤
      modulus.length * modulus.length := by
  have raw := schoolbook_work_coefficient_xor_le value value
  have trimBound := trimWords_length_le modulus
  have widthBound : value.length ≤ modulus.length := by omega
  exact raw.trans (Nat.mul_le_mul widthBound widthBound)

end Cryptopals.GF128WordSquareSchoolbookWork63
