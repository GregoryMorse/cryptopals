import Solution1_7

/-! CTR is XOR with an AES-derived stream. Byte offsets preserve chunk alignment. -/
namespace Cryptopals.CTR
open Cryptopals.FixedXor

def applyStream (stream : Nat → Byte) : Nat → List Byte → List Byte
  | _, [] => []
  | offset, value :: rest => (value ^^^ stream offset) :: applyStream stream (offset + 1) rest

theorem applyStream_length (stream : Nat → Byte) (offset : Nat) (data : List Byte) :
    (applyStream stream offset data).length = data.length := by
  induction data generalizing offset with
  | nil => rfl
  | cons first rest ih => simp [applyStream, ih]

theorem applyStream_twice (stream : Nat → Byte) (offset : Nat) (data : List Byte) :
    applyStream stream offset (applyStream stream offset data) = data := by
  induction data generalizing offset with
  | nil => rfl
  | cons first rest ih => simp [applyStream, xor_twice, ih]

theorem applyStream_append (stream : Nat → Byte) (offset : Nat) (left right : List Byte) :
    applyStream stream offset (left ++ right) =
      applyStream stream offset left ++ applyStream stream (offset + left.length) right := by
  induction left generalizing offset with
  | nil => simp [applyStream]
  | cons first rest ih =>
      simp [applyStream, ih, Nat.add_assoc, Nat.add_comm ]

def littleEndian (word : BitVec 64) : Vector Byte 8 :=
  Vector.ofFn fun index => BitVec.ofNat 8 (word.toNat >>> (index.val * 8))

def counterBlock (nonce counter : BitVec 64) : Cryptopals.AES128.State :=
  Vector.ofFn fun index =>
    if small : index.val < 8 then (littleEndian nonce)[index.val]
    else (littleEndian counter)[index.val - 8]

theorem counter_zero : counterBlock 0 0 = Vector.replicate 16 0 := by decide
theorem counter_one_layout :
    (counterBlock 0 1).toList = List.replicate 8 0 ++ [1] ++ List.replicate 7 0 := by decide
theorem nonce_one_layout :
    (counterBlock 1 0).toList = [1] ++ List.replicate 15 0 := by decide

theorem counter_nonce_byte (nonce counter : BitVec 64) (index : Fin 8) :
    (counterBlock nonce counter)[index.val] =
      BitVec.ofNat 8 (nonce.toNat >>> (index.val * 8)) := by
  simp [counterBlock, littleEndian, index.isLt]

theorem counter_count_byte (nonce counter : BitVec 64) (index : Fin 8) :
    (counterBlock nonce counter)[8 + index.val] =
      BitVec.ofNat 8 (counter.toNat >>> (index.val * 8)) := by
  have high : ¬(8 + index.val < 8) := by omega
  simp [counterBlock, littleEndian, high]

def streamByte (key : Cryptopals.AES128.State) (nonce : BitVec 64) (offset : Nat) : Byte :=
  (Cryptopals.AES128.encrypt key (counterBlock nonce (BitVec.ofNat 64 (offset / 16))))[offset % 16]

def crypt (key : Cryptopals.AES128.State) (nonce : BitVec 64)
    (offset : Nat) (data : List Byte) : List Byte :=
  applyStream (streamByte key nonce) offset data

theorem crypt_twice (key : Cryptopals.AES128.State) (nonce : BitVec 64)
    (offset : Nat) (data : List Byte) :
    crypt key nonce offset (crypt key nonce offset data) = data :=
  applyStream_twice _ _ _

theorem crypt_length (key : Cryptopals.AES128.State) (nonce : BitVec 64)
    (offset : Nat) (data : List Byte) : (crypt key nonce offset data).length = data.length :=
  applyStream_length _ _ _

theorem crypt_chunking (key : Cryptopals.AES128.State) (nonce : BitVec 64)
    (offset : Nat) (left right : List Byte) :
    crypt key nonce offset (left ++ right) =
      crypt key nonce offset left ++ crypt key nonce (offset + left.length) right :=
  applyStream_append _ _ _ _

def capacity : Nat := 16 * 2^64

theorem counter_does_not_wrap (offset : Nat) (inside : offset < capacity) :
    offset / 16 < 2^64 := by
  unfold capacity at inside
  omega

theorem every_selected_counter_does_not_wrap (offset length index : Nat)
    (range : offset + length ≤ capacity) (selected : index < length) :
    (offset + index) / 16 < 2^64 := by
  apply counter_does_not_wrap
  omega

def run : IO Unit := IO.println s!"CTR counter 1: {encode (counterBlock 0 1).toList}"

end Cryptopals.CTR
