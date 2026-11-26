import GF128WordDivisionCellWork63

set_option autoImplicit false

namespace Cryptopals.GF128WordSchoolbookWork63

open GF128WordPolynomial GF128WordDivisionCellWork63

abbrev Word := GF128Bit.Word

/-- Indexed-XOR list visits in the exact nested schoolbook row recursion. -/
def xorRowsVisits (right : List Word) :
    List Word → Nat → List Word → Nat
  | _, _, [] => 0
  | accumulator, offset, factor :: rest =>
      xorRowVisits accumulator offset factor right +
        xorRowsVisits right (xorRow accumulator offset factor right)
          (offset + 1) rest

theorem xor_rows_visits_le (right accumulator left : List Word)
    (offset : Nat) :
    xorRowsVisits right accumulator offset left ≤
      left.length * right.length * accumulator.length := by
  induction left generalizing accumulator offset with
  | nil => simp [xorRowsVisits]
  | cons factor rest ih =>
      have head := xor_row_visits_le accumulator offset factor right
      have tail := ih (xorRow accumulator offset factor right) (offset + 1)
      rw [length_xorRow] at tail
      simp only [xorRowsVisits, List.length_cons]
      calc
        _ ≤ right.length * accumulator.length +
              rest.length * right.length * accumulator.length :=
          Nat.add_le_add head tail
        _ = (rest.length + 1) * right.length * accumulator.length := by ring

structure SchoolbookWork where
  result : List Word
  cells : Nat
  fieldMultiplications : Nat
  coefficientXors : Nat

/-- Charge output allocation and trim, outer and inner row traversals, and
    the source-shaped indexed XORs. Field operations are counted separately. -/
def schoolbookWithWork (left right : List Word) : SchoolbookWork :=
  match left, right with
  | [], _ => ⟨[], 0, 0, 0⟩
  | _, [] => ⟨[], 0, 0, 0⟩
  | first :: rest, other :: tail =>
      let left := first :: rest
      let right := other :: tail
      let width := left.length + right.length - 1
      let accumulator := List.replicate width 0
      let raw := xorRows right accumulator 0 left
      ⟨trimWords raw,
        2 * width + left.length + left.length * right.length +
          xorRowsVisits right accumulator 0 left,
        left.length * right.length, left.length * right.length⟩

theorem schoolbook_work_result (left right : List Word) :
    (schoolbookWithWork left right).result = schoolbookMultiply left right := by
  cases left with
  | nil => simp [schoolbookWithWork, schoolbookMultiply]
  | cons first rest =>
      cases right with
      | nil => simp [schoolbookWithWork, schoolbookMultiply]
      | cons other tail => rfl

theorem schoolbook_work_cells_le (left right : List Word) :
    (schoolbookWithWork left right).cells ≤
      2 * (left.length + right.length - 1) + left.length +
        left.length * right.length +
          left.length * right.length *
            (left.length + right.length - 1) := by
  cases left with
  | nil => simp [schoolbookWithWork]
  | cons first rest =>
      cases right with
      | nil => simp [schoolbookWithWork]
      | cons other tail =>
          have visits := xor_rows_visits_le (other :: tail)
            (List.replicate
              ((first :: rest).length + (other :: tail).length - 1) 0)
            (first :: rest) 0
          simp only [List.length_replicate] at visits
          simp only [schoolbookWithWork]
          omega

theorem schoolbook_work_field_mul_le (left right : List Word) :
    (schoolbookWithWork left right).fieldMultiplications ≤
      left.length * right.length := by
  cases left with
  | nil => simp [schoolbookWithWork]
  | cons first rest =>
      cases right with
      | nil => simp [schoolbookWithWork]
      | cons other tail => rfl

theorem schoolbook_work_coefficient_xor_le (left right : List Word) :
    (schoolbookWithWork left right).coefficientXors ≤
      left.length * right.length := by
  cases left with
  | nil => simp [schoolbookWithWork]
  | cons first rest =>
      cases right with
      | nil => simp [schoolbookWithWork]
      | cons other tail => rfl

end Cryptopals.GF128WordSchoolbookWork63
