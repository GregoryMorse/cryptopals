import PackedMatrixSemantics
import GCM64HostSignatureRows
import GCM64FullMapRows

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Instantiate generic binary matrix packing at the existing full-width
source row constructors. This is row algebra and loop-index ordering only. -/
namespace Cryptopals.PackedRowConstruction64

open Cryptopals.PackedMatrixSemantics
open Cryptopals.GCM64HostSignatureRows
open Cryptopals.GCM64PackedDependency
open Cryptopals.GCM64FullMapRows
open Cryptopals.GCMLengthExtension

theorem full_row_transpose (power : Fin 17) (delta : Fin 128) (output : Fin 128) :
    (sourceMapRow output power delta).toNat =
      transpose (sourceColumn power delta) output := by
  exact sourceMapRow_toNat output power delta

theorem full_row_manual_dot (power : Fin 17) (delta : Fin 128)
    (output : Fin 128) (vector : Nat) :
    ((shiftedDotLoop 128 (sourceMapRow output power delta).toNat vector : Nat) : ZMod 2) =
      ∑ input : Fin 128,
        (if (sourceColumn power delta input).getLsbD output.val then 1 else 0) *
          Cryptopals.GCM64PackedSignatureSpan.unpackBits 128 vector input := by
  rw [full_row_transpose]
  exact transpose_dot _ output vector

theorem candidate_equation_manual_route (output : Fin 32) (candidate : Nat) :
    candidateEquation output candidate = packBooleanRow
      (fun position : Fin 2176 => decide (shiftedDotLoop 128
        (mapRow output (variablePower position) (variableBit position)) candidate = 1)) := by
  unfold candidateEquation
  congr 1
  funext position
  rw [shiftedDotLoop_eq_manualPackedDot]

theorem forced_row_major {count : Nat} (candidates : Fin count → GF128Bit.Word) :
    rowMajor (fun output : Fin 16 => fun candidate : Fin count =>
      candidateEquation (lowOutput output) (candidates candidate).toNat) =
      List.ofFn (forcedRows candidates) := by
  rw [row_major_eq_ofFn]
  rfl

theorem residual_row_major {count : Nat} (candidates : Fin count → GF128Bit.Word) :
    rowMajor (fun output : Fin 16 => fun candidate : Fin count =>
      candidateEquation (highOutput output) (candidates candidate).toNat) =
      List.ofFn (residualRows candidates) := by
  rw [row_major_eq_ofFn]
  rfl

theorem forced_row_numeric {count : Nat} (candidates : Fin count → GF128Bit.Word)
    (index : Fin (16 * count)) :
    forcedRows candidates index =
      candidateEquation (lowOutput index.divNat) (candidates index.modNat).toNat := rfl

theorem residual_row_numeric {count : Nat} (candidates : Fin count → GF128Bit.Word)
    (index : Fin (16 * count)) :
    residualRows candidates index =
      candidateEquation (highOutput index.divNat) (candidates index.modNat).toNat := rfl

theorem nested_index_numeric {count : Nat} (output : Fin 16) (candidate : Fin count) :
    (finProdFinEquiv (output, candidate)).val = output.val * count + candidate.val := by
  simp only [finProdFinEquiv, Equiv.coe_fn_mk, Nat.mul_comm, Nat.add_comm]

theorem empty_forced_row_list (candidates : Fin 0 → GF128Bit.Word) :
    List.ofFn (forcedRows candidates) = [] := by simp

theorem empty_residual_row_list (candidates : Fin 0 → GF128Bit.Word) :
    List.ofFn (residualRows candidates) = [] := by simp

end Cryptopals.PackedRowConstruction64
