import GF128WordSchoolbookWork63
import GF128BitWork63

set_option autoImplicit false

namespace Cryptopals.GF128WordSchoolbookBitWork63

open GF128WordPolynomial GF128WordSchoolbookWork63 GF128BitWork63

abbrev Word := GF128Bit.Word

/-- The executable row update with a bit-position charge for each field
    multiplication. List visits and coefficient XORs are charged separately. -/
def xorRowWithBitWork (accumulator : List Word) (offset : Nat)
    (factor : Word) : List Word → List Word × Nat
  | [] => (accumulator, 0)
  | coefficient :: rest =>
      let product := multiplyWithWork factor coefficient
      let later := xorRowWithBitWork
        (xorAt accumulator offset product.result) (offset + 1) factor rest
      (later.1, bitUnits product + later.2)

theorem xor_row_bit_result (accumulator : List Word) (offset : Nat)
    (factor : Word) (row : List Word) :
    (xorRowWithBitWork accumulator offset factor row).1 =
      xorRow accumulator offset factor row := by
  induction row generalizing accumulator offset with
  | nil => rfl
  | cons coefficient rest ih =>
      simp only [xorRowWithBitWork, xorRow, multiply_work_result, ih]

theorem xor_row_bit_charge_le (accumulator : List Word) (offset : Nat)
    (factor : Word) (row : List Word) :
    (xorRowWithBitWork accumulator offset factor row).2 ≤
      row.length * (770 * 128) := by
  induction row generalizing accumulator offset with
  | nil => rfl
  | cons coefficient rest ih =>
      have first := multiply_work_bit_units_le factor coefficient
      have later := ih
        (xorAt accumulator offset (multiplyWithWork factor coefficient).result)
        (offset + 1)
      simp only [xorRowWithBitWork, List.length_cons]
      omega

/-- The outer schoolbook loop, with its exact inner multiplication charges. -/
def xorRowsWithBitWork (right accumulator : List Word) (offset : Nat) :
    List Word → List Word × Nat
  | [] => (accumulator, 0)
  | factor :: rest =>
      let first := xorRowWithBitWork accumulator offset factor right
      let later := xorRowsWithBitWork right first.1 (offset + 1) rest
      (later.1, first.2 + later.2)

theorem xor_rows_bit_result (right accumulator : List Word)
    (offset : Nat) (left : List Word) :
    (xorRowsWithBitWork right accumulator offset left).1 =
      xorRows right accumulator offset left := by
  induction left generalizing accumulator offset with
  | nil => simp [xorRowsWithBitWork, xorRows]
  | cons factor rest ih =>
      simp only [xorRowsWithBitWork, xorRows, xor_row_bit_result, ih]

theorem xor_rows_bit_charge_le (right accumulator : List Word)
    (offset : Nat) (left : List Word) :
    (xorRowsWithBitWork right accumulator offset left).2 ≤
      left.length * right.length * (770 * 128) := by
  induction left generalizing accumulator offset with
  | nil => simp [xorRowsWithBitWork]
  | cons factor rest ih =>
      have first := xor_row_bit_charge_le accumulator offset factor right
      have later := ih (xorRowWithBitWork accumulator offset factor right).1
        (offset + 1)
      simp only [xorRowsWithBitWork, List.length_cons]
      calc
        _ ≤ right.length * (770 * 128) +
            rest.length * right.length * (770 * 128) :=
          Nat.add_le_add first later
        _ = (rest.length + 1) * right.length * (770 * 128) := by ring

structure SchoolbookBitWork where
  result : List Word
  bitCharge : Nat

def schoolbookWithBitWork : List Word → List Word → SchoolbookBitWork
  | [], _ => ⟨[], 0⟩
  | _, [] => ⟨[], 0⟩
  | first :: rest, other :: tail =>
      let left := first :: rest
      let right := other :: tail
      let width := left.length + right.length - 1
      let raw := xorRowsWithBitWork right (List.replicate width 0) 0 left
      ⟨trimWords raw.1, raw.2⟩

theorem schoolbook_bit_result (left right : List Word) :
    (schoolbookWithBitWork left right).result =
      schoolbookMultiply left right := by
  cases left with
  | nil => rfl
  | cons first rest =>
      cases right with
      | nil => rfl
      | cons other tail =>
          simp only [schoolbookWithBitWork, schoolbookMultiply,
            xor_rows_bit_result]

theorem schoolbook_bit_charge_le_counts (left right : List Word) :
    (schoolbookWithBitWork left right).bitCharge ≤
      (schoolbookWithWork left right).fieldMultiplications *
        (770 * 128) := by
  cases left with
  | nil => simp [schoolbookWithBitWork, schoolbookWithWork]
  | cons first rest =>
      cases right with
      | nil => simp [schoolbookWithBitWork, schoolbookWithWork]
      | cons other tail =>
          have bound := xor_rows_bit_charge_le (other :: tail)
            (List.replicate
              ((first :: rest).length + (other :: tail).length - 1) 0)
            0 (first :: rest)
          simpa only [schoolbookWithBitWork, schoolbookWithWork]
            using bound

theorem schoolbook_bit_charge_le_lengths (left right : List Word) :
    (schoolbookWithBitWork left right).bitCharge ≤
      left.length * right.length * (770 * 128) := by
  exact (schoolbook_bit_charge_le_counts left right).trans
    (Nat.mul_le_mul_right (770 * 128)
      (schoolbook_work_field_mul_le left right))

end Cryptopals.GF128WordSchoolbookBitWork63
