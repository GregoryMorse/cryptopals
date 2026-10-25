import BinaryAffineSemantics

set_option autoImplicit false

/-! Literal width mask, parity mask, RHS shift/OR and zero augmented-row
filter. No preprocessor output or successful equation check is supplied. -/
namespace Cryptopals.PackedAffineInput

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.PackedMatrixSemantics
open Cryptopals.BinaryInputPreparation
open Cryptopals.GCM64RrefNullspace
open Cryptopals.BinaryAffineSemantics

def packedRow (columns row value : Nat) : Nat :=
  masked columns row ||| ((value &&& 1) <<< columns)

theorem parity_mask (value : Nat) : value &&& 1 = value % 2 := by
  exact Nat.and_two_pow_sub_one_eq_mod value 1

theorem packed_bounded (columns row value : Nat) : packedRow columns row value < 2 ^ (columns + 1) := by
  apply Nat.or_lt_two_pow
  · exact (masked_bounded columns row).trans_le (Nat.pow_le_pow_right (by decide) (by omega))
  · rw [Nat.shiftLeft_eq, parity_mask]
    rw [Nat.pow_succ]
    have bitBound := Nat.mod_lt value (by decide : 0 < 2)
    nlinarith [Nat.two_pow_pos columns]

theorem coefficient_bit (columns row value : Nat) (column : Fin columns) :
    (packedRow columns row value).testBit column.val = (masked columns row).testBit column.val := by
  simp only [packedRow, Nat.testBit_or, Nat.testBit_shiftLeft,
    show ¬column.val ≥ columns by omega, decide_false, Bool.false_and, Bool.or_false]

theorem rhs_bit (columns row value : Nat) :
    (packedRow columns row value).testBit columns = value.testBit 0 := by
  rw [packedRow, Nat.testBit_or, Nat.testBit_lt_two_pow (masked_bounded columns row)]
  simp only [Bool.false_or, Nat.testBit_shiftLeft, ge_iff_le, le_refl, decide_true,
    Nat.sub_self, Bool.true_and, parity_mask]
  change (value % 2 ^ 1).testBit 0 = value.testBit 0
  rw [Nat.testBit_mod_two_pow]
  rfl

theorem unpack_coefficients (columns row value : Nat) (column : Fin columns) :
    unpackBits (columns + 1) (packedRow columns row value) column.castSucc = unpackBits columns row column := by
  change (if (packedRow columns row value).testBit column.val then (1 : ZMod 2) else 0) = _
  rw [coefficient_bit]
  exact congrFun (unpack_masked columns row) column

theorem unpack_rhs (columns row value : Nat) :
    unpackBits (columns + 1) (packedRow columns row value) (Fin.last columns) =
      (value : ZMod 2) := by
  change (if (packedRow columns row value).testBit columns then (1 : ZMod 2) else 0) = _
  simp only [rhs_bit, ← Nat.mod_two_eq_one_iff_testBit_zero]
  rw [← ZMod.natCast_mod value 2]
  rcases Nat.mod_two_eq_zero_or_one value with zero | one
  · simp only [zero, Nat.cast_zero, zero_ne_one, ite_false]
  · simp only [one, Nat.cast_one, ite_true]

theorem unpack_packed_row (columns row value : Nat) :
    unpackBits (columns + 1) (packedRow columns row value) =
      Fin.snoc (unpackBits columns row) (value : ZMod 2) := by
  funext column
  refine Fin.lastCases ?_ (fun index => ?_) column
  · rw [Fin.snoc_last, unpack_rhs]
  · rw [Fin.snoc_castSucc, unpack_coefficients]

def source {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) : Fin rows → Nat :=
  fun row => packedRow columns (matrix row) (values row)

theorem source_bounded {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) (row : Fin rows) :
    source columns matrix values row < 2 ^ (columns + 1) := packed_bounded _ _ _

theorem source_unpacks {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    (fun row => unpackBits (columns + 1) (source columns matrix values row)) =
      augment (fun row => unpackBits columns (matrix row)) (fun row => (values row : ZMod 2)) := by
  funext row
  exact unpack_packed_row columns (matrix row) (values row)

theorem source_mask_unchanged {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) (row : Fin rows) :
    masked (columns + 1) (source columns matrix values row) = source columns matrix values row := by
  rw [masked_eq_mod, Nat.mod_eq_of_lt (source_bounded columns matrix values row)]

theorem kept_exact {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) (row : Fin rows) :
    row ∈ kept (columns + 1) (source columns matrix values) ↔ source columns matrix values row ≠ 0 := by
  rw [kept_mem_iff, source_mask_unchanged]

theorem original_equations {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat)
    (vector : Fin columns → ZMod 2) :
    Solves (fun row => unpackBits (columns + 1) (source columns matrix values row)) vector ↔
      rowMap (fun row => unpackBits columns (matrix row)) vector = fun row => (values row : ZMod 2) := by
  rw [source_unpacks]
  unfold Solves
  rw [augment_coefficients, augment_rhs]

theorem prepared_equations {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat)
    (vector : Fin columns → ZMod 2) :
    Solves (fun row => unpackBits (columns + 1)
      (prepared (columns + 1) (source columns matrix values) row)) vector ↔
      rowMap (fun row => unpackBits columns (matrix row)) vector = fun row => (values row : ZMod 2) :=
  (equal_kernel_same_solutions _ _ (prepared_kernel _ _) vector).trans
    (original_equations columns matrix values vector)

theorem zero_columns_value (row value : Nat) : packedRow 0 row value = value % 2 := by
  simp only [packedRow, masked, pow_zero, Nat.sub_self, Nat.and_zero, Nat.shiftLeft_zero,
    Nat.zero_or, parity_mask]

end Cryptopals.PackedAffineInput
