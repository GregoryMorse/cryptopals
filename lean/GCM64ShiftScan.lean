import GCM64SelectedEffect

set_option autoImplicit false

/-! The C# cached-delta loop scans its `BigInteger` selector from low to high,
shifting `remaining` right after each index. These theorems verify the
width-bounded bit-vector model of that control flow and its GCM effect. -/
namespace Cryptopals.GCM64ShiftScan

open Cryptopals.GCM64SelectedEffect
open Cryptopals.GCM64PackedGrayWindow

/-- The scanner's `remaining >>= 1` state after `index` iterations. -/
def remainingAfter {width : Nat} (selection : BitVec width) : Nat → BitVec width
  | 0 => selection
  | index + 1 => (remainingAfter selection index) >>> 1

theorem remainingAfter_eq_shift {width : Nat}
    (selection : BitVec width) (index : Nat) :
    remainingAfter selection index = selection >>> index := by
  induction index with
  | zero => simp [remainingAfter, BitVec.ushiftRight_zero]
  | succ index ih =>
      change (remainingAfter selection index) >>> 1 =
        selection >>> (index + 1)
      rw [ih]
      apply BitVec.eq_of_toNat_eq
      simp only [BitVec.toNat_ushiftRight]
      rw [Nat.shiftRight_add]

/-- The tested low bit in iteration `index` is the input selector's bit at
that index. -/
theorem remainingAfter_bit {width : Nat}
    (selection : BitVec width) (index : Nat) :
    (remainingAfter selection index).getLsbD 0 =
      selection.getLsbD index := by
  rw [remainingAfter_eq_shift]
  simp [BitVec.getLsbD_ushiftRight]

theorem remainingAfter_width_zero {width : Nat}
    (selection : BitVec width) :
    remainingAfter selection width = 0 := by
  rw [remainingAfter_eq_shift]
  exact BitVec.ushiftRight_eq_zero (Nat.le_refl width)

/-- The contribution tested at each C# loop index. -/
def shiftScan {width output : Nat}
    (basis : Fin width → BitVec output) (selection : BitVec width) :
    List (Fin width) → BitVec output
  | [] => 0
  | index :: rest =>
      (if (remainingAfter selection index.val).getLsbD 0
        then basis index else 0) ^^^ shiftScan basis selection rest

theorem shiftScan_eq_selectedXor {width output : Nat}
    (basis : Fin width → BitVec output) (selection : BitVec width)
    (items : List (Fin width)) :
    shiftScan basis selection items = selectedXor basis selection items := by
  induction items with
  | nil => rfl
  | cons index rest ih =>
      simp only [shiftScan, selectedXor, remainingAfter_bit, ih]

/-- Every effect added by the C#-style shift scan composes to the packed
GCM oracle effect for the complete 2,176-bit selector. -/
theorem shiftScan_effect_eq_packed {count : Nat}
    (rows : Fin count → Nat) (selection : BitVec 2176) :
    shiftScan
      (fun index : Fin 2176 =>
        packedRows rows ((1 : BitVec 2176) <<< index.val))
      selection (List.finRange 2176) = packedRows rows selection := by
  rw [shiftScan_eq_selectedXor, selected_effect_eq_packed]

end Cryptopals.GCM64ShiftScan
