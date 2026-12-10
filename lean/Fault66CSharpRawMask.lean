import Rsa39ByteFoldEquiv
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! C#'s 16-byte big-endian scalar draw clears the top three bits of the
first byte. The resulting integer is the original word modulo `2^125`.
Uniformity of the bytes supplied by the OS remains an explicit premise. -/
namespace Cryptopals.Fault66CSharpRawMask

open Cryptopals.Rsa39ByteSampler
open Cryptopals.Rsa39ByteFoldEquiv
open Cryptopals.FixedXor

private theorem fold_seed (bytes : List Byte) (seed : Nat) :
    bytes.foldl (fun value byte => 256 * value + byte.toNat) seed =
      seed * 256 ^ bytes.length + manualDecode bytes := by
  induction bytes generalizing seed with
  | nil => simp [manualDecode]
  | cons first rest ih =>
      simp only [List.foldl_cons, List.length_cons, pow_succ]
      rw [ih (256 * seed + first.toNat)]
      have firstStep : manualDecode (first :: rest) =
          first.toNat * 256 ^ rest.length + manualDecode rest := by
        simpa [manualDecode] using ih first.toNat
      rw [firstStep]
      ring

theorem decode_cons (first : Byte) (rest : List Byte) :
    manualDecode (first :: rest) =
      first.toNat * 256 ^ rest.length + manualDecode rest := by
  simpa [manualDecode] using fold_seed rest first.toNat

theorem first_byte_mask (first : Byte) :
    (first &&& (31 : Byte)).toNat = first.toNat % 32 := by
  simpa [BitVec.toNat_and] using
    (Nat.and_two_pow_sub_one_eq_mod first.toNat 5)

theorem masked_decode_eq_mod (first : Byte) (rest : List Byte)
    (length : rest.length = 15) :
    manualDecode ((first &&& (31 : Byte)) :: rest) =
      manualDecode (first :: rest) % (2 ^ 125) := by
  rw [decode_cons, decode_cons, first_byte_mask, length]
  have low : manualDecode rest < 256 ^ 15 := by
    rw [manualDecode_eq_wideByteWord]
    simpa only [length] using
      Cryptopals.NoisyTimingBudget.wide_byte_word_lt rest
  have split : first.toNat = 32 * (first.toNat / 32) +
      first.toNat % 32 := by omega
  norm_num only [show 256 ^ 15 = 2 ^ 120 by decide] at low ⊢
  omega

theorem sixteen_byte_raw_space :
    256 ^ 16 = 8 * (2 * 2 ^ 124) := by decide

/-- Source-shaped unsigned big-endian read after `bytes[0] &= 0x1f`. -/
def csharpMaskedValue (bytes : Fin 16 → Byte) : Nat :=
  match List.ofFn bytes with
  | [] => 0
  | first :: rest =>
      manualDecode ((first &&& (31 : Byte)) :: rest)

theorem csharp_masked_value_eq_mod (bytes : Fin 16 → Byte) :
    csharpMaskedValue bytes =
      manualDecode (List.ofFn bytes) % (2 ^ 125) := by
  have size : (List.ofFn bytes).length = 16 := by simp
  have notNil : List.ofFn bytes ≠ [] := by
    intro empty
    have impossible := congrArg List.length empty
    simp at impossible
  cases h : List.ofFn bytes with
  | nil => exact False.elim (notNil h)
  | cons first rest =>
      have tailSize : rest.length = 15 := by
        simp only [h, List.length_cons] at size
        omega
      simp only [csharpMaskedValue, h]
      exact masked_decode_eq_mod first rest tailSize

def csharpMaskedWord (bytes : Fin 16 → Byte) : Fin (2 ^ 125) :=
  ⟨csharpMaskedValue bytes, by
    rw [csharp_masked_value_eq_mod]
    exact Nat.mod_lt _ (by positivity)⟩

theorem csharp_masked_word_eq_big_endian_mod
    (bytes : Fin 16 → Byte) :
    (csharpMaskedWord bytes).val =
      (bigEndianEquiv 16
        (fun index => byteEquivFin (bytes index))).val % (2 ^ 125) := by
  rw [← manualDecode_ofFn_eq_bigEndianEquiv,
    ← csharp_masked_value_eq_mod]
  rfl

/-- Every 125-bit residue has eight 128-bit source words before masking. -/
theorem raw_mask_eight_to_one (target : Fin (2 * 2 ^ 124)) :
    ((Finset.univ : Finset (Fin (8 * (2 * 2 ^ 124)))).filter
      (fun raw => raw.val % (2 * 2 ^ 124) = target.val)).card = 8 :=
  raw_residue_fiber_count 8 (2 ^ 124) target

def csharpRawWord (bytes : Fin 16 → Byte) :
    Fin (8 * (2 * 2 ^ 124)) :=
  Fin.cast sixteen_byte_raw_space
    (bigEndianEquiv 16
      (fun index => byteEquivFin (bytes index)))

theorem csharp_masked_eq_generic_mask (bytes : Fin 16 → Byte) :
    (csharpMaskedWord bytes).val =
      (maskedWord 8 (2 ^ 124) (by positivity)
        (csharpRawWord bytes)).val := by
  rw [csharp_masked_word_eq_big_endian_mod]
  change (bigEndianEquiv 16
      (fun index => byteEquivFin (bytes index))).val % (2 ^ 125) =
    (csharpRawWord bytes).val % (2 * 2 ^ 124)
  simp only [csharpRawWord, Fin.val_cast]
  congr 1

end Cryptopals.Fault66CSharpRawMask
