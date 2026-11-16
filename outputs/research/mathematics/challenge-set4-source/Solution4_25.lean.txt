import Solution3_18

/-! A zero edit discloses the CTR stream at that offset. -/
namespace Cryptopals.CTREdit
open Cryptopals.FixedXor Cryptopals.CTR

def recover (stream : Nat → Byte) (offset : Nat) (plaintext : List Byte) : List Byte :=
  xorBytes (applyStream stream offset plaintext)
    (applyStream stream offset (List.replicate plaintext.length 0))

theorem zero_edit_recovers (stream : Nat → Byte) (offset : Nat) (plaintext : List Byte) :
    recover stream offset plaintext = plaintext := by
  induction plaintext generalizing offset with
  | nil => rfl
  | cons first rest ih =>
      simpa [recover, applyStream, xorBytes, xor_twice, List.replicate_succ] using
        congrArg (List.cons first) (ih (offset + 1))

theorem zero_edit_same_length (stream : Nat → Byte) (offset count : Nat) :
    (applyStream stream offset (List.replicate count 0)).length = count := by
  rw [applyStream_length, List.length_replicate]

theorem arbitrary_aes_key_recovery (key : Cryptopals.AES128.State) (nonce : BitVec 64)
    (offset : Nat) (plaintext : List Byte) :
    recover (streamByte key nonce) offset plaintext = plaintext :=
  zero_edit_recovers _ _ _

theorem edit_chunk_alignment (stream : Nat → Byte) (offset : Nat) (left right : List Byte) :
    applyStream stream offset (left ++ right) =
      applyStream stream offset left ++ applyStream stream (offset + left.length) right :=
  applyStream_append _ _ _ _

def run : IO Unit := IO.println "CTR edit: ciphertext XOR edit(zeros) recovers the plaintext."
end Cryptopals.CTREdit
