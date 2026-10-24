import GCM65DotParity
import GCM64PackedSignatureSpan
import GCM64RrefNullspace
import Mathlib.Logic.Equiv.Fin.Basic

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Dimension-parametric semantics of the manual packed binary matrix
operations. Inputs are unsigned integers; every width, including zero,
is covered. Truncation is explicit rather than an assumed input bound. -/
namespace Cryptopals.PackedMatrixSemantics

open Cryptopals.GCMLengthExtension
open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace

theorem unpack_zero (width : Nat) : unpackBits width 0 = 0 := by
  funext index
  simp [unpackBits]

theorem unpack_mod (width value : Nat) :
    unpackBits width (value % 2 ^ width) = unpackBits width value := by
  funext index
  have same : (value % 2 ^ width).testBit index.val = value.testBit index.val := by
    change (BitVec.ofNat width value).toNat.testBit index.val = _
    rw [BitVec.testBit_toNat, BitVec.getLsbD_ofNat]
    simp only [index.isLt, decide_true, Bool.true_and]
  simp only [unpackBits, same]

theorem unpack_pack {width : Nat} (entries : Fin width → Bool) :
    unpackBits width (packBooleanRow entries) =
      fun index => if entries index then 1 else 0 := by
  funext index
  rw [unpackBits, packBooleanRow_testBit]

theorem pack_unpack (width value : Nat) :
    packBooleanRow (fun index : Fin width => value.testBit index.val) =
      value % 2 ^ width := by
  apply unpackBits_injective_bounded width _ _
    (packBooleanRow_lt_two_pow _) (Nat.mod_lt _ (by positivity))
  rw [unpack_pack, unpack_mod]
  rfl

theorem pack_unpack_bounded (width value : Nat) (bounded : value < 2 ^ width) :
    packBooleanRow (fun index : Fin width => value.testBit index.val) = value := by
  rw [pack_unpack, Nat.mod_eq_of_lt bounded]

theorem manual_dot_linear (width row vector : Nat) :
    ((manualPackedDot width row vector : Nat) : ZMod 2) =
      dot (unpackBits width row) (unpackBits width vector) := by
  rw [manualPackedDot_eq_bit_sum, ZMod.natCast_mod, Nat.cast_sum]
  unfold dot
  rw [Finset.sum_fin_eq_sum_range]
  apply Finset.sum_congr rfl
  intro index member
  simp only [dite_eq_left (Finset.mem_range.mp member)]
  simp only [unpackBits]
  cases row.testBit index <;> cases vector.testBit index <;> rfl

theorem shifted_dot_linear (width row vector : Nat) :
    ((shiftedDotLoop width row vector : Nat) : ZMod 2) =
      dot (unpackBits width row) (unpackBits width vector) := by
  rw [shiftedDotLoop_eq_manualPackedDot, manual_dot_linear]

theorem manual_dot_zero_iff (width row vector : Nat) :
    manualPackedDot width row vector = 0 ↔
      dot (unpackBits width row) (unpackBits width vector) = 0 := by
  have bounded : manualPackedDot width row vector < 2 :=
    Nat.mod_lt _ (by decide)
  rw [← manual_dot_linear]
  constructor
  · intro zero
    simp only [zero, Nat.cast_zero]
  · intro zero
    have cases : manualPackedDot width row vector = 0 ∨
        manualPackedDot width row vector = 1 := by omega
    rcases cases with result | one
    · exact result
    · simp only [one, Nat.cast_one, one_ne_zero] at zero

theorem manual_dot_width_zero (row vector : Nat) : manualPackedDot 0 row vector = 0 := by
  rw [manualPackedDot_eq_bit_sum]
  simp

def transpose {inputs outputs : Nat} (columns : Fin inputs → BitVec outputs) :
    Fin outputs → Nat :=
  fun output => packBooleanRow (fun input => (columns input).getLsbD output.val)

theorem transpose_bit {inputs outputs : Nat}
    (columns : Fin inputs → BitVec outputs) (output : Fin outputs) (input : Fin inputs) :
    (transpose columns output).testBit input.val = (columns input).getLsbD output.val :=
  packBooleanRow_testBit _ input

theorem transpose_bounded {inputs outputs : Nat}
    (columns : Fin inputs → BitVec outputs) (output : Fin outputs) :
    transpose columns output < 2 ^ inputs := packBooleanRow_lt_two_pow _

theorem unpack_transpose {inputs outputs : Nat}
    (columns : Fin inputs → BitVec outputs) (output : Fin outputs) :
    unpackBits inputs (transpose columns output) =
      fun input => if (columns input).getLsbD output.val then 1 else 0 :=
  unpack_pack _

theorem transpose_dot {inputs outputs : Nat}
    (columns : Fin inputs → BitVec outputs) (output : Fin outputs) (vector : Nat) :
    ((shiftedDotLoop inputs (transpose columns output) vector : Nat) : ZMod 2) =
      ∑ input : Fin inputs,
        (if (columns input).getLsbD output.val then 1 else 0) *
          unpackBits inputs vector input := by
  rw [shifted_dot_linear, unpack_transpose]
  rfl

def flatRow {outer inner : Nat} (rows : Fin outer → Fin inner → Nat) :
    Fin (outer * inner) → Nat :=
  fun index => rows (finProdFinEquiv.symm index).1 (finProdFinEquiv.symm index).2

def rowMajor {outer inner : Nat} (rows : Fin outer → Fin inner → Nat) : List Nat :=
  (List.ofFn (fun row => List.ofFn (rows row))).flatten

theorem flat_row_nested {outer inner : Nat}
    (rows : Fin outer → Fin inner → Nat) (row : Fin outer) (column : Fin inner) :
    flatRow rows (finProdFinEquiv (row, column)) = rows row column := by
  simp only [flatRow, Equiv.symm_apply_apply]

theorem flat_row_numeric {outer inner : Nat}
    (rows : Fin outer → Fin inner → Nat) (index : Fin (outer * inner)) :
    flatRow rows index = rows index.divNat index.modNat := rfl

theorem row_major_eq_ofFn {outer inner : Nat} (rows : Fin outer → Fin inner → Nat) :
    rowMajor rows = List.ofFn (flatRow rows) := by
  rw [List.ofFn_mul]
  unfold rowMajor
  congr 1
  apply congrArg List.ofFn
  funext row
  apply congrArg List.ofFn
  funext column
  have indexBound : row.val * inner + column.val < outer * inner := by
    have productBound := Nat.mul_le_mul_right inner (Nat.succ_le_of_lt row.isLt)
    rw [Nat.succ_mul] at productBound
    omega
  have same : (⟨row.val * inner + column.val, indexBound⟩ : Fin (outer * inner)) =
      finProdFinEquiv (row, column) := by
    apply Fin.ext
    simp only [finProdFinEquiv, Equiv.coe_fn_mk, Nat.mul_comm, Nat.add_comm]
  rw [same, flat_row_nested]

theorem row_major_length {outer inner : Nat} (rows : Fin outer → Fin inner → Nat) :
    (rowMajor rows).length = outer * inner := by
  rw [row_major_eq_ofFn, List.length_ofFn]

theorem row_major_get {outer inner : Nat}
    (rows : Fin outer → Fin inner → Nat) (index : Fin (outer * inner)) :
    (rowMajor rows).get ⟨index.val, by rw [row_major_length]; exact index.isLt⟩ =
      flatRow rows index := by
  simp only [row_major_eq_ofFn, List.get_eq_getElem, List.getElem_ofFn]

theorem row_major_zero_outer (inner : Nat) (rows : Fin 0 → Fin inner → Nat) :
    rowMajor rows = [] := by simp [rowMajor]

theorem row_major_zero_inner (outer : Nat) (rows : Fin outer → Fin 0 → Nat) :
    rowMajor rows = [] := by
  apply List.eq_nil_of_length_eq_zero
  rw [row_major_length, Nat.mul_zero]

theorem packed_kernel_iff {rowCount width : Nat} (rows : Fin rowCount → Nat)
    (vector : Nat) :
    rowMap (fun row => unpackBits width (rows row)) (unpackBits width vector) = 0 ↔
      ∀ row, manualPackedDot width (rows row) vector = 0 := by
  rw [rowMap_zero_iff]
  exact forall_congr' (fun row => (manual_dot_zero_iff width (rows row) vector).symm)

end Cryptopals.PackedMatrixSemantics
