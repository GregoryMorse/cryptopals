import PackedAffineParticular

set_option autoImplicit false

/-! The literal terminal contradiction scan rejects exactly unsatisfiable
systems. Accepted data contains the actual OR-fold particular solution. -/
namespace Cryptopals.PackedAffineSolver

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.PackedMatrixSemantics
open Cryptopals.PackedPivotRefinement
open Cryptopals.BinaryInputPreparation
open Cryptopals.BinaryAffineSemantics
open Cryptopals.PackedAffineInput
open Cryptopals.PackedAffineController

def badRow (columns value : Nat) : Bool := (masked columns value == 0) && value.testBit columns

def reject {rows columns : Nat} (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1)) : Bool :=
  (List.finRange rows).any (fun row => badRow columns (state.matrix row))

theorem zero_mask_iff (columns value : Nat) : masked columns value = 0 ↔ unpackBits columns value = 0 := by
  constructor
  · intro zero
    rw [← unpack_masked, zero, unpack_zero]
  · intro zero
    apply unpackBits_injective_bounded columns _ 0 (masked_bounded _ _) (by positivity)
    rw [unpack_masked, zero, unpack_zero]

theorem bad_row_iff (columns value : Nat) : badRow columns value = true ↔
    unpackBits columns value = 0 ∧ unpackBits (columns + 1) value (Fin.last columns) ≠ 0 := by
  simp only [badRow, Bool.and_eq_true, beq_iff_eq, zero_mask_iff]
  have rhsIff : value.testBit columns = true ↔ unpackBits (columns + 1) value (Fin.last columns) ≠ 0 := by
    change value.testBit columns = true ↔ (if value.testBit columns then (1 : ZMod 2) else 0) ≠ 0
    cases value.testBit columns <;> decide
  rw [rhsIff]

theorem state_coefficients {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1)) (row : Fin rows) :
    coefficients (Cryptopals.PackedColumnController.view state).matrix row = unpackBits columns (state.matrix row) := rfl

theorem reject_iff_inconsistent {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    reject state = true ↔ ¬Cryptopals.BinaryAffineReadout.Consistent (Cryptopals.PackedColumnController.view state) := by
  simp only [reject, List.any_eq_true, List.mem_finRange, true_and, bad_row_iff]
  constructor
  · rintro ⟨row, zero, nonzero⟩ consistent
    have after := (Cryptopals.BinaryAffineReadout.zero_coefficients_iff_tail _ valid row).1
      (by rw [state_coefficients]; exact zero)
    exact nonzero (consistent row after)
  · intro inconsistent
    have witness : ∃ row : Fin rows, (Cryptopals.PackedColumnController.view state).rank ≤ row.val ∧
        rhs (Cryptopals.PackedColumnController.view state).matrix row ≠ 0 := by
      simpa only [Cryptopals.BinaryAffineReadout.Consistent, not_forall, not_imp, exists_prop] using inconsistent
    obtain ⟨row, after, nonzero⟩ := witness
    exact ⟨row, by rw [← state_coefficients]; exact
      (Cryptopals.BinaryAffineReadout.zero_coefficients_iff_tail _ valid row).2 after, nonzero⟩

theorem reject_false_iff_consistent {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1))
    (valid : Cryptopals.BinaryColumnInvariant.Prefix (Cryptopals.PackedColumnController.view state) columns) :
    reject state = false ↔ Cryptopals.BinaryAffineReadout.Consistent (Cryptopals.PackedColumnController.view state) := by
  rw [Bool.eq_false_iff]
  simpa only [not_not] using not_congr (reject_iff_inconsistent state valid)

def solve {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) : Option Nat :=
  let state := result columns matrix values
  if reject state then none
  else some (Cryptopals.PackedAffineParticular.computed state (result_prefix columns matrix values))

theorem rejected_iff_no_solution {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    solve columns matrix values = none ↔
      ¬∃ vector : Fin columns → ZMod 2,
        rowMap (fun row => unpackBits columns (matrix row)) vector = fun row => (values row : ZMod 2) := by
  have rejected := Cryptopals.BinaryAffineReadout.inconsistent_iff_no_solution
    (Cryptopals.PackedColumnController.view (result columns matrix values)) (result_prefix columns matrix values)
  simp only [solve, ite_eq_left_iff, Option.some_ne_none, imp_false, not_not]
  rw [reject_iff_inconsistent _ (result_prefix columns matrix values), rejected]
  apply not_congr
  apply exists_congr
  intro vector
  exact result_equations columns matrix values vector

theorem accepted_value {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) (value : Nat)
    (accepted : solve columns matrix values = some value) :
    reject (result columns matrix values) = false ∧
      value = Cryptopals.PackedAffineParticular.computed
        (result columns matrix values) (result_prefix columns matrix values) := by
  dsimp only [solve] at accepted
  split at accepted
  · contradiction
  next good => exact ⟨by simpa using good, (Option.some.inj accepted).symm⟩

theorem accepted_bounded {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) (value : Nat)
    (accepted : solve columns matrix values = some value) : value < 2 ^ columns := by
  rw [(accepted_value columns matrix values value accepted).2]
  exact Cryptopals.PackedAffineParticular.computed_bounded _ _

theorem accepted_solves {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) (value : Nat)
    (accepted : solve columns matrix values = some value) :
    rowMap (fun row => unpackBits columns (matrix row)) (unpackBits columns value) =
      fun row => (values row : ZMod 2) := by
  obtain ⟨notRejected, actual⟩ := accepted_value columns matrix values value accepted
  apply (result_equations columns matrix values _).1
  rw [actual, Cryptopals.PackedAffineParticular.computed_unpacks]
  exact Cryptopals.BinaryAffineReadout.particular_solves _ (result_prefix columns matrix values)
    ((reject_false_iff_consistent _ (result_prefix columns matrix values)).1 notRejected)

theorem accepted_solution_set {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) (value : Nat)
    (accepted : solve columns matrix values = some value) (vector : Fin columns → ZMod 2) :
    (rowMap (fun row => unpackBits columns (matrix row)) vector = fun row => (values row : ZMod 2)) ↔
      vector - unpackBits columns value ∈ LinearMap.ker (rowMap (fun row => unpackBits columns (matrix row))) := by
  have result := Cryptopals.BinaryAffineReadout.affine_coset
    (augment (fun row => unpackBits columns (matrix row)) (fun row => (values row : ZMod 2)))
    (unpackBits columns value) (by
      unfold Solves
      rw [augment_coefficients, augment_rhs]
      exact accepted_solves columns matrix values value accepted) vector
  simpa only [Solves, augment_coefficients, augment_rhs] using result

theorem contradiction_scan_work {rows columns : Nat}
    (state : Cryptopals.PackedColumnController.PackedState rows (columns + 1)) :
    (List.finRange rows).length = rows ∧ (reject state = true ∨ reject state = false) :=
  ⟨List.length_finRange, by cases reject state <;> simp⟩

end Cryptopals.PackedAffineSolver
