import PolynomialCheckedPipelineOutputWork63
import PolynomialDdfSourceXorBudget63

set_option autoImplicit false
set_option Elab.async false

/-! Attach the existing cached-DDF source call-tree cell and listed XOR
charges to the normalized input actually consumed by `monicRun`. -/
namespace Cryptopals.PolynomialCheckedCachedDdfAccount63

open GF128WordPolynomial GF128WordDivision
open PolynomialDdfSourceCallBudget63 PolynomialDdfSourceXorBudget63
open DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfGcdCellBudget63
open PolynomialDdfDivisionCellBudget63
open PolynomialDdfSquareDivisionXorBudget63
open PolynomialDdfDirectDivisionXorBudget63
open PolynomialDdfGcdXorBudget63
open PolynomialCheckedPipelineOutputWork63

abbrev Word := GF128Bit.Word

def sourceCellCap (degree : Nat) : Nat :=
  degree *
    (8 * (128 * squareCellCap (degree + 1)) +
      7 * gcdCellCap (degree + 3) +
      5 * divisionCellCap (degree + 3))

def sourceListedXorBitCap (degree : Nat) : Nat :=
  degree * (128 * ((7 * 2) +
      8 * (128 * ((degree + 1) * (degree + 1))))) +
    degree * 128 * (8 * (128 * squareDivisionXorCap (degree + 1))) +
    degree * 128 * (7 * gcdXorCap (degree + 3) +
      4 * directCap (degree + 3))

def checkedSourceCells (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  totalSourceCells (PolynomialNormalization63.normalized value nonempty)

def checkedSourceListedXorBits (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  totalSourceListedXorBits
    (PolynomialNormalization63.normalized value nonempty)

theorem checked_source_cells_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    checkedSourceCells value nonempty ≤
      sourceCellCap (denote value).natDegree := by
  have bound := total_source_cells_le_degree
    (PolynomialNormalization63.normalized value nonempty)
  rw [PolynomialNormalization63.normalized_degree value nonempty] at bound
  exact bound

theorem checked_source_listed_xor_bits_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    checkedSourceListedXorBits value nonempty ≤
      sourceListedXorBitCap (denote value).natDegree := by
  have bound := total_source_listed_xor_bits_le_degree
    (PolynomialNormalization63.normalized value nonempty)
  rw [PolynomialNormalization63.normalized_degree value nonempty] at bound
  exact bound

def checkedSourceAndOutputCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  checkedSourceCells value nonempty +
    checkedSourceListedXorBits value nonempty +
      checkedPipelineOutputCells
        (PolynomialNormalization63.normalized value nonempty)

def checkedSourceAndOutputCap (degree : Nat) : Nat :=
  sourceCellCap degree + sourceListedXorBitCap degree + 3 * degree

theorem checked_source_and_output_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    checkedSourceAndOutputCharge value nonempty ≤
      checkedSourceAndOutputCap (denote value).natDegree := by
  have output := factor_entries_with_output_cells_le_degree value nonempty
  change checkedPipelineOutputCells
    (PolynomialNormalization63.normalized value nonempty) ≤ _ at output
  unfold checkedSourceAndOutputCharge checkedSourceAndOutputCap
  exact Nat.add_le_add
    (Nat.add_le_add
      (checked_source_cells_le value nonempty)
      (checked_source_listed_xor_bits_le value nonempty))
    output

end Cryptopals.PolynomialCheckedCachedDdfAccount63
