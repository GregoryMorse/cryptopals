import Solution3_18
import Solution2_16

namespace Cryptopals.CTRBitflip
open Cryptopals.FixedXor

def forgeByte (ciphertext known desired : Byte) : Byte := ciphertext ^^^ (known ^^^ desired)

theorem forged_byte_decrypts (stream known desired : Byte) :
    forgeByte (known ^^^ stream) known desired ^^^ stream = desired := by
  unfold forgeByte
  calc
    _ = desired ^^^ ((known ^^^ known) ^^^ (stream ^^^ stream)) := by ac_rfl
    _ = desired := by simp

theorem chosen_bytes_decrypt (stream known desired : List Byte)
    (h₁ : stream.length = known.length) (h₂ : known.length = desired.length) :
    xorBytes (List.zipWith (fun c pair => forgeByte c pair.1 pair.2)
      (xorBytes known stream) (known.zip desired)) stream = desired := by
  induction known generalizing stream desired with
  | nil => cases stream <;> cases desired <;> simp_all [xorBytes]
  | cons byte rest ih =>
      cases stream with
      | nil => simp at h₁
      | cons mask masks =>
          cases desired with
          | nil => simp at h₂
          | cons target targets =>
              simp only [List.length_cons, Nat.succ.injEq] at h₁ h₂
              simp only [xorBytes, List.zipWith_cons_cons, List.zip_cons_cons]
              rw [forged_byte_decrypts]
              exact congrArg (List.cons target) (ih masks targets h₁ h₂)

theorem quoting_removes_metacharacters (data : List Byte) :
    0x3b ∉ Cryptopals.BitflipAttack.quote data ∧ 0x3d ∉ Cryptopals.BitflipAttack.quote data :=
  Cryptopals.BitflipAttack.quoted_has_no_metacharacters data

theorem same_position_only (ciphertext delta : Nat → Byte) (position other : Nat)
    (different : other ≠ position) :
    (fun i => if i = position then ciphertext i ^^^ delta i else ciphertext i) other =
      ciphertext other := by simp [different]

def run : IO Unit := IO.println "CTR: a ciphertext delta changes only the same plaintext bytes."
end Cryptopals.CTRBitflip
