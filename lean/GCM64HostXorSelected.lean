import GCM64PackedRowProvenance
import GCM64PackedSignatureEffect
import GCM64SelectedEffect

set_option autoImplicit false

/-! Numeric representation of the host's selected-signature XOR. The
BitVec low-bit loop is already proved equivalent to the finite selected-bit
fold; this file identifies that fold with the host's bounded Nat XOR. -/
namespace Cryptopals.GCM64HostXorSelected

open Cryptopals.GCM64SelectedEffect
open Cryptopals.GCM64PackedGrayWindow
open Cryptopals.GCM64HostSignatureRows
open Cryptopals.GCM64PackedSignatureEffect

private theorem nat_fold_cast (output : ℕ) (values : List ℕ) :
    BitVec.ofNat output (values.foldr Nat.xor 0) =
      (values.map (BitVec.ofNat output)).foldr BitVec.xor 0 := by
  induction values with
  | nil => simp
  | cons head tail ih => simp [ih]

private theorem selected_fold {width output : ℕ}
    (basis : Fin width → BitVec output) (selection : BitVec width)
    (items : List (Fin width)) :
    selectedXor basis selection items =
      (items.map fun index =>
        if selection.getLsbD index.val then basis index else 0).foldr
          BitVec.xor 0 := by
  induction items with
  | nil => rfl
  | cons index rest ih => simp [selectedXor, ih]

theorem host_xor_selected_eq_lowbit {width output : ℕ}
    (rows : Fin width → ℕ) (mask : ℕ) :
    BitVec.ofNat output
      (Cryptopals.GCM64PackedRowProvenance.xorSelected rows mask) =
      xorSelectedLowbit (fun index => BitVec.ofNat output (rows index))
        (BitVec.ofNat width mask) := by
  rw [xorSelectedLowbit_eq_fold, selected_fold]
  unfold Cryptopals.GCM64PackedRowProvenance.xorSelected
  rw [nat_fold_cast]
  simp only [List.ofFn_eq_map, List.map_map, Function.comp_def]
  congr 1
  apply List.map_congr_left
  intro index _
  have bit : (BitVec.ofNat width mask).getLsbD index.val =
      mask.testBit index.val := by
    rw [BitVec.getLsbD_ofNat]
    simp [index.isLt]
  rw [bit]
  cases mask.testBit index.val <;> simp

private theorem foldr_xor_bounded (output : ℕ) (values : List ℕ)
    (bounded : ∀ value ∈ values, value < 2 ^ output) :
    values.foldr Nat.xor 0 < 2 ^ output := by
  induction values with
  | nil => positivity
  | cons head tail ih =>
      have headBound : head < 2 ^ output :=
        bounded head (by simp)
      have tailBound : ∀ value ∈ tail, value < 2 ^ output := by
        intro value member
        exact bounded value (by simp [member])
      change head ^^^ tail.foldr Nat.xor 0 < 2 ^ output
      exact Nat.xor_lt_two_pow headBound (ih tailBound)

theorem host_xor_selected_bounded {width output : ℕ}
    (rows : Fin width → ℕ) (mask : ℕ)
    (rowBound : ∀ index, rows index < 2 ^ output) :
    Cryptopals.GCM64PackedRowProvenance.xorSelected rows mask <
      2 ^ output := by
  unfold Cryptopals.GCM64PackedRowProvenance.xorSelected
  apply foldr_xor_bounded output
  intro value member
  obtain ⟨index, rfl⟩ := List.mem_ofFn.mp member
  split
  · exact rowBound index
  · positivity

theorem host_xor_selected_toNat_eq_lowbit {width output : ℕ}
    (rows : Fin width → ℕ) (mask : ℕ)
    (rowBound : ∀ index, rows index < 2 ^ output) :
    Cryptopals.GCM64PackedRowProvenance.xorSelected rows mask =
      (xorSelectedLowbit
        (fun index => BitVec.ofNat output (rows index))
        (BitVec.ofNat width mask)).toNat := by
  have same := congrArg (fun word : BitVec output => word.toNat)
    (host_xor_selected_eq_lowbit (output := output) rows mask)
  simpa [BitVec.toNat_ofNat,
    Nat.mod_eq_of_lt (host_xor_selected_bounded rows mask rowBound)]
    using same

def onehotResidualSignatures {count : ℕ}
    (candidates : Fin count → Cryptopals.GF128Bit.Word) :
    Fin 2176 → ℕ :=
  fun index =>
    (packedRows (residualRows candidates)
      ((1 : BitVec 2176) <<< index.val)).toNat

theorem host_selected_signature_eq_packed {count : ℕ}
    (candidates : Fin count → Cryptopals.GF128Bit.Word)
    (tweak : ℕ) :
    Cryptopals.GCM64PackedRowProvenance.xorSelected
      (onehotResidualSignatures candidates) tweak =
      packedSignature candidates tweak := by
  have bounded : ∀ index : Fin 2176,
      onehotResidualSignatures candidates index < 2 ^ (16 * count) := by
    intro index
    exact BitVec.isLt _
  rw [host_xor_selected_toNat_eq_lowbit
    (output := 16 * count) (onehotResidualSignatures candidates)
    tweak bounded]
  have basis :
      (fun index : Fin 2176 =>
        BitVec.ofNat (16 * count)
          (onehotResidualSignatures candidates index)) =
      (fun index : Fin 2176 =>
        packedRows (residualRows candidates)
          ((1 : BitVec 2176) <<< index.val)) := by
    funext index
    simp [onehotResidualSignatures]
  rw [basis, lowbit_effect_eq_packed]
  rfl

theorem onehot_signature_eq_source_row {count : ℕ}
    (candidates : Fin count → Cryptopals.GF128Bit.Word)
    (index : Fin 2176) :
    onehotResidualSignatures candidates index =
      sourceRowSignature candidates
        (((1 : BitVec 2176) <<< index.val).toNat) := by
  rw [sourceRowSignature_eq_packedSignature]
  unfold onehotResidualSignatures packedSignature
  rw [BitVec.ofNat_toNat]
  simp only [BitVec.setWidth_eq]

theorem host_source_row_xor_eq_packed {count : ℕ}
    (candidates : Fin count → Cryptopals.GF128Bit.Word)
    (tweak : ℕ) :
    Cryptopals.GCM64PackedRowProvenance.xorSelected
      (fun index : Fin 2176 =>
        sourceRowSignature candidates
          (((1 : BitVec 2176) <<< index.val).toNat))
      tweak = packedSignature candidates tweak := by
  have sourceRows : (fun index : Fin 2176 =>
      sourceRowSignature candidates
        (((1 : BitVec 2176) <<< index.val).toNat)) =
      onehotResidualSignatures candidates := by
    funext index
    exact (onehot_signature_eq_source_row candidates index).symm
  rw [sourceRows]
  exact host_selected_signature_eq_packed candidates tweak

end Cryptopals.GCM64HostXorSelected
