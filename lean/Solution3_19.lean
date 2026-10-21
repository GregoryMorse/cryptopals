import Solution3_18
import Solution1_3

/-! Reused keystream cancels, and explicit plaintext cribs recover the reused mask. -/
namespace Cryptopals.CTRSubstitution
open Cryptopals.FixedXor Cryptopals.SingleByteXor Cryptopals.Search

theorem reused_stream_cancels (a b stream : Byte) :
    (a ^^^ stream) ^^^ (b ^^^ stream) = a ^^^ b := by
  calc
    _ = (a ^^^ b) ^^^ (stream ^^^ stream) := by ac_rfl
    _ = a ^^^ b := by simp

theorem crib_recovers_stream (plaintext stream : Byte) :
    (plaintext ^^^ stream) ^^^ plaintext = stream := by
  rw [BitVec.xor_comm plaintext stream]
  exact xor_twice stream plaintext

theorem crib_decrypts_other_record (a b stream : Byte) :
    (b ^^^ stream) ^^^ ((a ^^^ stream) ^^^ a) = b := by
  rw [crib_recovers_stream]
  exact xor_twice b stream

theorem crib_decrypts_other_record_list (a b : List Byte) (stream : Nat → Byte)
    (offset : Nat) (sameLength : a.length = b.length) :
    xorBytes (Cryptopals.CTR.applyStream stream offset b)
      (xorBytes (Cryptopals.CTR.applyStream stream offset a) a) = b := by
  induction a generalizing b offset with
  | nil =>
      cases b with
      | nil => rfl
      | cons _ _ => simp at sameLength
  | cons first rest ih =>
      cases b with
      | nil => simp at sameLength
      | cons other tail =>
          have tails : rest.length = tail.length := by simpa using sameLength
          simpa [xorBytes, Cryptopals.CTR.applyStream,
            crib_decrypts_other_record] using ih tail (offset + 1) tails

def capitalizationPrior (byte : Byte) : Int :=
  if 65 ≤ byte.toNat ∧ byte.toNat ≤ 90 then 100
  else if 97 ≤ byte.toNat ∧ byte.toNat ≤ 122 then -100 else 0

def columnScore (first : Bool) (column : List Byte) (key : Byte) : Rat :=
  mkRat ((column.map fun value =>
    byteScore (value ^^^ key) + if first then capitalizationPrior (value ^^^ key) else 0).sum) 1

def estimate (first : Bool) (column : List Byte) : Byte :=
  bestBy (columnScore first column) 0 keys

theorem estimate_optimal (first : Bool) (column : List Byte) (key : Byte) :
    columnScore first column key ≤ columnScore first column (estimate first column) :=
  best_ge_member _ keys 0 key (all_keys key)

theorem estimate_recovers_unique (first : Bool) (column : List Byte) (key : Byte)
    (unique : ∀ other, other ≠ key → columnScore first column other < columnScore first column key) :
    estimate first column = key :=
  best_recovers_unique _ keys 0 key (all_keys key) unique

def run : IO Unit :=
  IO.println s!"Known-byte crib recovers stream: {encode [((0x41 : Byte) ^^^ 0xa7) ^^^ 0x41]}"

end Cryptopals.CTRSubstitution
