import CompleteBinaryController
import GCM64HostXorSelected

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Recompute each returned row from the original bounded integer rows and
its generated provenance mask. The finite XOR fold agrees with the existing
bounded low-bit loop; exact integer equality follows from packing bounds. -/
namespace Cryptopals.BinaryProvenanceReplay

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.PackedPivotRefinement
open Cryptopals.CompleteBinaryController

def recompute {rows : Nat} (source : Fin rows → Nat) (mask : Nat) : Nat :=
  Cryptopals.GCM64PackedRowProvenance.xorSelected source mask

theorem unpack_fold_xor (width : Nat) (values : List Nat) :
    unpackBits width (values.foldr Nat.xor 0) = (values.map (unpackBits width)).sum := by
  induction values with
  | nil => exact Cryptopals.PackedMatrixSemantics.unpack_zero width
  | cons value rest ih =>
      change unpackBits width (value ^^^ rest.foldr Nat.xor 0) =
        unpackBits width value + (rest.map (unpackBits width)).sum
      rw [unpackBits_xor, ih]

theorem unpack_recompute {rows : Nat} (width : Nat) (source : Fin rows → Nat) (mask : Nat) :
    unpackBits width (recompute source mask) =
      fun column => ∑ row : Fin rows,
        unpackBits rows mask row * unpackBits width (source row) column := by
  unfold recompute Cryptopals.GCM64PackedRowProvenance.xorSelected
  rw [unpack_fold_xor, List.map_ofFn, List.sum_ofFn]
  funext column
  simp only [Finset.sum_apply, Function.comp_def]
  apply Finset.sum_congr rfl
  intro row _
  cases bit : mask.testBit row.val <;> simp [unpackBits, bit]

theorem recompute_bounded {rows : Nat} (width : Nat) (source : Fin rows → Nat) (mask : Nat)
    (bounded : ∀ row, source row < 2 ^ width) : recompute source mask < 2 ^ width :=
  Cryptopals.GCM64HostXorSelected.host_xor_selected_bounded source mask bounded

theorem recompute_lowbit {rows : Nat} (width : Nat) (source : Fin rows → Nat) (mask : Nat)
    (bounded : ∀ row, source row < 2 ^ width) :
    recompute source mask = (Cryptopals.GCM64SelectedEffect.xorSelectedLowbit
      (fun row => BitVec.ofNat width (source row)) (BitVec.ofNat rows mask)).toNat :=
  Cryptopals.GCM64HostXorSelected.host_xor_selected_toNat_eq_lowbit source mask bounded

theorem selector_exact {rows : Nat} (mask : Nat) (bounded : mask < 2 ^ rows) :
    (BitVec.ofNat rows mask).toNat = mask := by rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt bounded]

theorem replay_result {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (bounded : ∀ row, source row < 2 ^ width)
    (row : Fin (Cryptopals.BinaryInputPreparation.kept width source).length) :
    recompute source (resultMasks width source row) = (result width source).matrix row := by
  apply unpackBits_injective_bounded width _ _
    (recompute_bounded width source _ bounded) (result_bounded width source row)
  exact (unpack_recompute width source _).trans
    (congrFun (result_provenance width source) row).symm

def pivotMask {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    Fin (result width source).rank → Nat :=
  fun row => resultMasks width source (Fin.castLE (result_prefix width source).rankBound row)

theorem pivot_mask_bounded {rows : Nat} (width : Nat) (source : Fin rows → Nat)
    (row : Fin (result width source).rank) : pivotMask width source row < 2 ^ rows :=
  result_masks_bounded width source _

end Cryptopals.BinaryProvenanceReplay
