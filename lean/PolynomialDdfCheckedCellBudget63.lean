import PolynomialDdfCheckedLayerBudget63
import PolynomialDdfControlCellBudget63

set_option autoImplicit false

namespace Cryptopals.PolynomialDdfCheckedCellBudget63

open GF128WordPolynomial SquareFreeSource63
open PolynomialDdfCheckedLayerBudget63

abbrev Layers (input : Input) := PolynomialDdfCheckedLayerBudget63.Layers input
abbrev GoodLayers (input : Input) := traced_good input
noncomputable abbrev D (input : Input) := (denote input.value).natDegree

/-- Initial divisions and the exact cached-DDF source call-tree cell charge
    on the checked square-free layers. -/
noncomputable def checkedSourceCells (input : Input) : Nat :=
  PolynomialDdfDivisionCellBudget63.initialCellSum (Layers input) (GoodLayers input) +
    PolynomialDdfSourceCallBudget63.sourceCellSum (Layers input) (GoodLayers input)

theorem checked_source_cells_le (input : Input) :
    checkedSourceCells input ≤ D input *
      (8 * (128 * DdfCachedSquareWork63.squareCellCap (D input + 1)) +
       7 * PolynomialDdfGcdCellBudget63.gcdCellCap (D input + 3) +
       5 * PolynomialDdfDivisionCellBudget63.divisionCellCap (D input + 3)) := by
  let entries := Layers input
  let good := GoodLayers input
  have width : SquareFreeDegreeBudget63.weight entries + 1 ≤ D input + 1 := by
    rw [traced_weight_eq_degree input]
  have rounds : PolynomialDdfDegreeBudget63.roundSum entries good ≤ D input :=
    traced_rounds_le_degree input
  have length : entries.length ≤ D input := by
    have bound := SquareFreeDegreeBudget63.length_le_weight entries good
    rw [traced_weight_eq_degree input] at bound
    exact bound
  have square := PolynomialDdfSquareCellBudget63.square_cell_sum_le_round_sum
    entries good (D input + 1) width
  have gcd := PolynomialDdfGcdCellBudget63.gcd_cell_sum_le_round_sum
    entries good (D input + 1) width
  have division := PolynomialDdfDivisionCellBudget63.division_cell_sum_le_round_sum
    entries good (D input + 1) width
  have initial := PolynomialDdfDivisionCellBudget63.initial_cell_sum_le_length
    entries good (D input + 1) width
  have source := PolynomialDdfSourceCallBudget63.source_cell_sum_le entries good
  have squareCap := square.trans (Nat.mul_le_mul_right
    (128 * DdfCachedSquareWork63.squareCellCap (D input + 1)) rounds)
  have gcdCap := gcd.trans (Nat.mul_le_mul_right
    (PolynomialDdfGcdCellBudget63.gcdCellCap (D input + 3)) rounds)
  have divisionCap := division.trans (Nat.mul_le_mul_right
    (2 * PolynomialDdfDivisionCellBudget63.divisionCellCap (D input + 3)) rounds)
  have initialCap := initial.trans (Nat.mul_le_mul_right
    (PolynomialDdfDivisionCellBudget63.divisionCellCap (D input + 3)) length)
  have sourceCap := source.trans (Nat.add_le_add
    (Nat.add_le_add (Nat.mul_le_mul_left 8 squareCap)
      (Nat.mul_le_mul_left 7 gcdCap))
    (Nat.mul_le_mul_left 2 divisionCap))
  calc
    checkedSourceCells input ≤
        D input * PolynomialDdfDivisionCellBudget63.divisionCellCap (D input + 3) +
        (8 * (D input * (128 * DdfCachedSquareWork63.squareCellCap (D input + 1))) +
         7 * (D input * PolynomialDdfGcdCellBudget63.gcdCellCap (D input + 3)) +
         2 * (D input * (2 * PolynomialDdfDivisionCellBudget63.divisionCellCap (D input + 3)))) :=
      Nat.add_le_add initialCap sourceCap
    _ = _ := by ring

/-- Linked-list controller and branch overhead of the cached-DDF source
    on exactly the checked layers, excluding charged field operations. -/
noncomputable def checkedControlCells (input : Input) : Nat :=
  PolynomialDdfControlCellBudget63.controlCellSum (Layers input) (GoodLayers input)

theorem checked_control_cells_le (input : Input) :
    checkedControlCells input ≤ D input * (D input + 11) +
      D input * (D input + 2) := by
  let entries := Layers input
  let good := GoodLayers input
  have width : SquareFreeDegreeBudget63.weight entries + 1 ≤ D input + 1 := by
    rw [traced_weight_eq_degree input]
  have rounds : PolynomialDdfDegreeBudget63.roundSum entries good ≤ D input :=
    traced_rounds_le_degree input
  have length : entries.length ≤ D input := by
    have bound := SquareFreeDegreeBudget63.length_le_weight entries good
    rw [traced_weight_eq_degree input] at bound
    exact bound
  have source := PolynomialDdfControlCellBudget63.control_cell_sum_le
    entries good (D input + 1) width
  have roundCap := Nat.mul_le_mul_right (D input + 11) rounds
  have lengthCap := Nat.mul_le_mul_right (D input + 2) length
  unfold checkedControlCells
  calc
    _ ≤ PolynomialDdfDegreeBudget63.roundSum entries good * (D input + 11) +
        entries.length * (D input + 2) := by simpa only [Nat.add_assoc] using source
    _ ≤ D input * (D input + 11) + D input * (D input + 2) :=
      Nat.add_le_add roundCap lengthCap

end Cryptopals.PolynomialDdfCheckedCellBudget63
