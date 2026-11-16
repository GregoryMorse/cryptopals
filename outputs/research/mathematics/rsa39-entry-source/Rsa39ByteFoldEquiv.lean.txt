import Rsa39ByteSampler
import Mathlib.Algebra.BigOperators.Fin
import Mathlib.Data.Fin.Rev
import Mathlib.Data.Nat.Size
import Mathlib.Probability.UniformOn

/-!
Finite big-endian byte blocks as exact uniform raw integers. Reversing the
byte coordinates before the standard base-256 equivalence makes the most
significant source byte carry the highest power of 256.
-/

namespace Cryptopals.Rsa39ByteFoldEquiv

open Cryptopals.FixedXor
open Cryptopals.Rsa39ByteSampler
open MeasureTheory ProbabilityTheory

set_option exponentiation.threshold 1000000

def bigEndianEquiv (width : Nat) :
    (Fin width → Fin 256) ≃ Fin (256^width) :=
  (Equiv.piCongrLeft' (fun _ : Fin width => Fin 256)
    (Fin.revPerm)).trans finFunctionFinEquiv

theorem bigEndianEquiv_apply (width : Nat)
    (bytes : Fin width → Fin 256) :
    (bigEndianEquiv width bytes).val =
      ∑ index : Fin width,
        (bytes (Fin.rev index)).val * 256^index.val := by
  simp [bigEndianEquiv, Equiv.piCongrLeft']

def foldFinBytes {width : Nat} (bytes : Fin width → Fin 256) : Nat :=
  (List.ofFn bytes).foldl (fun value byte => 256 * value + byte.val) 0

theorem foldFinBytes_succ (width : Nat)
    (bytes : Fin (width + 1) → Fin 256) :
    foldFinBytes bytes =
      256 * foldFinBytes (fun index => bytes (Fin.castSucc index)) +
        (bytes (Fin.last width)).val := by
  unfold foldFinBytes
  conv_lhs => rw [List.ofFn_succ']
  simp only [List.concat_eq_append, List.foldl_concat]

theorem bigEndianEquiv_succ (width : Nat)
    (bytes : Fin (width + 1) → Fin 256) :
    (bigEndianEquiv (width + 1) bytes).val =
      256 * (bigEndianEquiv width
        (fun index => bytes (Fin.castSucc index))).val +
        (bytes (Fin.last width)).val := by
  rw [bigEndianEquiv_apply, Fin.sum_univ_succ]
  simp only [Fin.rev_zero, Fin.rev_succ, Fin.val_zero,
    Fin.val_succ, pow_zero, pow_succ, mul_one]
  rw [bigEndianEquiv_apply]
  conv_rhs => rw [Finset.mul_sum]
  simp only [mul_comm, mul_left_comm, add_comm]

theorem foldFinBytes_eq_bigEndianEquiv (width : Nat)
    (bytes : Fin width → Fin 256) :
    foldFinBytes bytes = (bigEndianEquiv width bytes).val := by
  induction width with
  | zero => simp [foldFinBytes]
  | succ width ih =>
      rw [foldFinBytes_succ, bigEndianEquiv_succ]
      rw [ih]

def byteEquivFin : Byte ≃ Fin 256 where
  toFun := fun byte => (byte.toFin : Fin (2^8))
  invFun := fun value => BitVec.ofFin (value : Fin (2^8))
  left_inv := by intro byte; rfl
  right_inv := by intro value; rfl

theorem manualDecode_ofFn_eq_bigEndianEquiv (width : Nat)
    (bytes : Fin width → Byte) :
    manualDecode (List.ofFn bytes) =
      (bigEndianEquiv width (fun index => byteEquivFin (bytes index))).val := by
  rw [← foldFinBytes_eq_bigEndianEquiv]
  have hFold : ∀ (initial : Nat) (source : List Byte),
      source.foldl (fun value byte => 256 * value + byte.toNat) initial =
        (source.map byteEquivFin).foldl
          (fun value byte => 256 * value + byte.val) initial := by
    intro initial source
    induction source generalizing initial with
    | nil => rfl
    | cons head tail ih =>
        simp only [List.foldl_cons, List.map_cons]
        simpa [byteEquivFin] using
          ih (256 * initial + head.toNat)
  simpa only [manualDecode, foldFinBytes,
    List.ofFn_comp' bytes byteEquivFin] using
    hFold 0 (List.ofFn bytes)

/-- Applying the manual big-endian bijection independently to all 256
attempts is itself a bijection of the entire sampler table. -/
def wordTableEquiv (width : Nat) :
    (Fin 256 → Fin width → Fin 256) ≃
      (Fin 256 → Fin (256^width)) :=
  Equiv.piCongrRight (fun _ => bigEndianEquiv width)

theorem wordTableEquiv_apply (width : Nat)
    (bytes : Fin 256 → Fin width → Fin 256)
    (attempt : Fin 256) :
    wordTableEquiv width bytes attempt =
      bigEndianEquiv width (bytes attempt) := rfl

theorem uniform_equiv_event
    {A B : Type*} [Fintype A] [Fintype B]
    [MeasurableSpace A] [MeasurableSingletonClass A]
    [MeasurableSpace B] [MeasurableSingletonClass B]
    (equiv : A ≃ B) (event : Finset B) :
    uniformOn (Set.univ : Set A) {value | equiv value ∈ event} =
      uniformOn (Set.univ : Set B) (event : Set B) := by
  classical
  let preimage : Finset A := event.image equiv.symm
  have hPreimage : {value : A | equiv value ∈ event} =
      (preimage : Set A) := by
    ext value
    simp [preimage]
  rw [hPreimage]
  have hLeft := uniformOn_apply_finset
    (s := (Finset.univ : Finset A)) (t := preimage)
  have hRight := uniformOn_apply_finset
    (s := (Finset.univ : Finset B)) (t := event)
  simp only [Finset.univ_inter, Finset.card_univ] at hLeft hRight
  have hLeft' : uniformOn (Set.univ : Set A) (preimage : Set A) =
      (preimage.card : ENNReal) / Fintype.card A := by
    simpa using hLeft
  have hRight' : uniformOn (Set.univ : Set B) (event : Set B) =
      (event.card : ENNReal) / Fintype.card B := by
    simpa using hRight
  rw [hLeft', hRight']
  have hCard : preimage.card = event.card :=
    Finset.card_image_iff.mpr equiv.symm.injective.injOn
  rw [hCard, Fintype.card_congr equiv]

theorem uniform_word_table_event (width : Nat)
    (event : Finset (Fin 256 → Fin (256^width)))
    [MeasurableSpace (Fin 256 → Fin width → Fin 256)]
    [MeasurableSingletonClass (Fin 256 → Fin width → Fin 256)]
    [MeasurableSpace (Fin 256 → Fin (256^width))]
    [MeasurableSingletonClass (Fin 256 → Fin (256^width))] :
    uniformOn (Set.univ : Set (Fin 256 → Fin width → Fin 256))
      {bytes | wordTableEquiv width bytes ∈ event} =
    uniformOn (Set.univ : Set (Fin 256 → Fin (256^width)))
      (event : Set _) :=
  uniform_equiv_event (wordTableEquiv width) event

/-- The exact 129-byte candidate and 128-byte witness raw spaces used by
the default Python/C# RSA generator. The lower witness mask retains one
ignored high bit; the upper witness mask retains none. -/
theorem candidate_raw_space :
    256^129 = 128 * (2 * 2^1024) := by decide

theorem witness_raw_space_lower :
    256^128 = 2 * (2 * 2^1022) := by decide

theorem witness_raw_space_upper :
    256^128 = 1 * (2 * 2^1023) := by decide

/-- Python `bit_length` and .NET `GetBitLength` both correspond to
`Nat.size` for a nonnegative integer. These are the byte widths selected by
their shared `(bits + 7) / 8` sampler formula. -/
theorem candidate_source_width :
    (Nat.size (2^1024) + 7) / 8 = 129 := by
  rw [Nat.size_pow]

theorem witness_source_width (bound : Nat)
    (hLower : 2^1022 ≤ bound) (hUpper : bound < 2^1024) :
    (Nat.size bound + 7) / 8 = 128 := by
  have hSizeLower : 1022 < Nat.size bound := by
    exact Nat.lt_size.mpr hLower
  have hSizeUpper : Nat.size bound ≤ 1024 :=
    Nat.size_le.mpr hUpper
  omega

end Cryptopals.Rsa39ByteFoldEquiv
