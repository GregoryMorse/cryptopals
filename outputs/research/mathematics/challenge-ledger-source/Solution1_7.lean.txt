import AES

/-! ECB applies the same concrete AES-128 permutation to each complete block.
Block vectors make the 16-byte contract explicit; padding is not an ECB operation. -/
namespace Cryptopals.ECB
open Cryptopals.FixedXor
abbrev Block := Cryptopals.AES128.State

def encrypt (key : Block) (plaintext : List Block) : List Block :=
  plaintext.map (Cryptopals.AES128.encrypt key)

def decrypt (key : Block) (ciphertext : List Block) : List Block :=
  ciphertext.map (Cryptopals.AES128.decrypt key)

theorem decrypt_encrypt (key : Block) (plaintext : List Block) :
    decrypt key (encrypt key plaintext) = plaintext := by
  simp [decrypt, encrypt, List.map_map, Function.comp_def,
    Cryptopals.AES128.decrypt_encrypt]

theorem encrypt_length (key : Block) (plaintext : List Block) :
    (encrypt key plaintext).length = plaintext.length := by simp [encrypt]

theorem decrypt_length (key : Block) (ciphertext : List Block) :
    (decrypt key ciphertext).length = ciphertext.length := by simp [decrypt]

theorem same_blocks_same_ciphertext (key a b : Block) (equal : a = b) :
    Cryptopals.AES128.encrypt key a = Cryptopals.AES128.encrypt key b :=
  congrArg (Cryptopals.AES128.encrypt key) equal

theorem ciphertext_equal_iff_plaintext_equal (key a b : Block) :
    Cryptopals.AES128.encrypt key a = Cryptopals.AES128.encrypt key b ↔ a = b := by
  constructor
  · exact Cryptopals.AES128.encrypt_injective key a b
  · exact congrArg (Cryptopals.AES128.encrypt key)

theorem fips197_ecb_vector :
    encrypt Cryptopals.AES128.nistKey [Cryptopals.AES128.nistPlaintext]
      = [Cryptopals.AES128.nistCiphertext] := by
  simp [encrypt, Cryptopals.AES128.fips197_encrypt]

-- video:program-entry:start
def run : IO Unit := do
  let answer := encrypt Cryptopals.AES128.nistKey [Cryptopals.AES128.nistPlaintext]
  unless answer == [Cryptopals.AES128.nistCiphertext] do
    throw (IO.userError "Challenge 7 FIPS 197 example failed")
  for block in answer do
    IO.println s!"FIPS 197 ciphertext: {encode block.toList}"
-- video:program-entry:end

end Cryptopals.ECB
