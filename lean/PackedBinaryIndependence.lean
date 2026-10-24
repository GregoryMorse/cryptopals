import GCM64PackedSignatureSpan
import GCM64GrayScan

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Finite binary linear algebra: the exact integer/bit-vector packing of
independent signatures preserves all coefficients of a selected XOR sum.
The signature width is arbitrary; no identity minor is required. -/
namespace Cryptopals.PackedBinaryIndependence

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64GrayScan

def bits {width : Nat} (value : BitVec width) : Fin width → ZMod 2 :=
  unpackBits width value.toNat

theorem bits_zero (width : Nat) : bits (0 : BitVec width) = 0 := by
  funext index
  simp [bits, unpackBits]

theorem bits_xor {width : Nat} (left right : BitVec width) :
    bits (left ^^^ right) = bits left + bits right := by
  exact unpackBits_xor width left.toNat right.toNat

theorem bits_injective (width : Nat) :
    Function.Injective (bits (width := width)) := by
  intro left right same
  apply BitVec.eq_of_toNat_eq
  exact unpackBits_injective_bounded width left.toNat right.toNat
    (BitVec.isLt left) (BitVec.isLt right) same

theorem bits_injective_iff {width : Nat} (left right : BitVec width) :
    bits left = bits right ↔ left = right :=
  (bits_injective width).eq_iff

theorem bits_coefficient {width : Nat} (value : BitVec width)
    (index : Fin width) :
    bits value index = if value.getLsbD index.val then 1 else 0 := by
  simp [bits, unpackBits, BitVec.testBit_toNat, index.isLt]

theorem signature_selected_fold {width : Nat}
    (basis : Fin 17 → BitVec 2176)
    (signature : BitVec 2176 → BitVec width)
    (preservesXor : ∀ left right,
      signature (left ^^^ right) = signature left ^^^ signature right)
    (preservesZero : signature 0 = 0)
    (selection : BitVec 17) (items : List (Fin 17)) :
    bits (signature (selectedXor basis selection items)) =
      (items.map (fun index =>
        bits selection index • bits (signature (basis index)))).sum := by
  induction items with
  | nil =>
      change bits (signature 0) = 0
      rw [preservesZero, bits_zero]
  | cons index rest ih =>
      simp only [selectedXor, preservesXor, bits_xor, ih,
        List.map_cons, List.sum_cons]
      congr 1
      rw [bits_coefficient]
      by_cases selected : selection.getLsbD index.val = true
      · simp only [selected, ite_true, one_smul]
      · simp only [selected, Bool.false_eq_true, ite_false, zero_smul]
        rw [preservesZero, bits_zero]

theorem signature_selected_sum {width : Nat}
    (basis : Fin 17 → BitVec 2176)
    (signature : BitVec 2176 → BitVec width)
    (preservesXor : ∀ left right,
      signature (left ^^^ right) = signature left ^^^ signature right)
    (preservesZero : signature 0 = 0) (selection : BitVec 17) :
    bits (signature (selectedTweak basis selection)) =
      ∑ index : Fin 17,
        bits selection index • bits (signature (basis index)) := by
  rw [selectedTweak, signature_selected_fold basis signature
    preservesXor preservesZero]
  simp only [List.finRange, List.map_ofFn, Function.comp_def, List.sum_ofFn]

theorem independent_signature_injective {width : Nat}
    (basis : Fin 17 → BitVec 2176)
    (signature : BitVec 2176 → BitVec width)
    (preservesXor : ∀ left right,
      signature (left ^^^ right) = signature left ^^^ signature right)
    (preservesZero : signature 0 = 0)
    (independent : LinearIndependent (ZMod 2)
      (fun index => bits (signature (basis index)))) :
    Function.Injective
      (fun selection : BitVec 17 =>
        signature (selectedTweak basis selection)) := by
  intro left right same
  dsimp only at same
  apply bits_injective 17
  funext index
  apply independent.eq_coords_of_eq (i := index)
  rw [← signature_selected_sum basis signature preservesXor preservesZero,
    ← signature_selected_sum basis signature preservesXor preservesZero, same]

theorem independent_signature_nonzero {width : Nat}
    (basis : Fin 17 → BitVec 2176)
    (signature : BitVec 2176 → BitVec width)
    (preservesXor : ∀ left right,
      signature (left ^^^ right) = signature left ^^^ signature right)
    (preservesZero : signature 0 = 0)
    (independent : LinearIndependent (ZMod 2)
      (fun index => bits (signature (basis index))))
    (selection : BitVec 17) (nonzero : selection ≠ 0) :
    signature (selectedTweak basis selection) ≠ 0 := by
  intro zero
  apply nonzero
  apply independent_signature_injective basis signature
    preservesXor preservesZero independent
  simpa only [selectedTweak_zero, preservesZero] using zero

/-- A linear map from 17 selected binary directions into 16 bits has a
nonzero kernel element. Independence of the separately packed signatures
ensures that element remains distinguishable, and Gray enumeration visits
it within exactly the finite nonzero search domain. -/
theorem independent_window_gray_coverage {width : Nat}
    (basis : Fin 17 → BitVec 2176)
    (constraint : BitVec 2176 → BitVec 16)
    (constraintXor : ∀ left right,
      constraint (left ^^^ right) = constraint left ^^^ constraint right)
    (signature : BitVec 2176 → BitVec width)
    (preservesXor : ∀ left right,
      signature (left ^^^ right) = signature left ^^^ signature right)
    (preservesZero : signature 0 = 0)
    (independent : LinearIndependent (ZMod 2)
      (fun index => bits (signature (basis index)))) :
    ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
      constraint (selectedTweak basis
        (Cryptopals.GCMGray.encode (BitVec.ofNat 17 index))) = 0 ∧
      signature (selectedTweak basis
        (Cryptopals.GCMGray.encode (BitVec.ofNat 17 index))) ≠ 0 := by
  apply rank_certified_gray_scan_finds_progress basis constraint constraintXor
    (fun value => signature value ≠ 0)
  exact independent_signature_nonzero basis signature
    preservesXor preservesZero independent

end Cryptopals.PackedBinaryIndependence
