import Solution2_10
import Solution1_3

namespace Cryptopals.BitflipAttack
open Cryptopals.FixedXor Cryptopals.CBC

def decryptBlock (key previous ciphertext : Block) : Block :=
  xorBlock (Cryptopals.AES128.decrypt key ciphertext) previous

theorem previous_ciphertext_delta (key previous ciphertext delta : Block) :
    decryptBlock key (xorBlock previous delta) ciphertext =
      xorBlock (decryptBlock key previous ciphertext) delta := by
  exact (xorBlock_assoc _ _ _).symm

theorem chosen_plaintext_forgery (key previous known desired : Block) :
    decryptBlock key (xorBlock previous (xorBlock known desired))
      (Cryptopals.AES128.encrypt key (xorBlock known previous)) = desired := by
  apply Vector.ext
  intro index bound
  simp only [decryptBlock, Cryptopals.AES128.decrypt_encrypt, xorBlock, Vector.getElem_zipWith]
  ac_nf0
  simp only [Cryptopals.AES128.xor_cancel]

theorem third_block_unaffected (key iv first second third delta : Block) :
    (Cryptopals.CBC.decrypt key iv [xorBlock first delta, second, third])[2]? =
      (Cryptopals.CBC.decrypt key iv [first, second, third])[2]? := by
  simp only [Cryptopals.CBC.decrypt, List.getElem?_cons_zero, List.getElem?_cons_succ]

def quoteByte (byte : Byte) : List Byte :=
  if byte = 0x3b then [0x25, 0x33, 0x42]
  else if byte = 0x3d then [0x25, 0x33, 0x44] else [byte]

def quote (data : List Byte) : List Byte := data.flatMap quoteByte

set_option maxRecDepth 100000 in
theorem quoted_byte_clean (byte : Byte) :
    0x3b ∉ quoteByte byte ∧ 0x3d ∉ quoteByte byte := by
  have all : ∀ byte : Fin 256,
      0x3b ∉ quoteByte (BitVec.ofFin byte) ∧ 0x3d ∉ quoteByte (BitVec.ofFin byte) := by decide
  exact all byte.toFin

theorem quoted_has_no_metacharacters (data : List Byte) :
    0x3b ∉ quote data ∧ 0x3d ∉ quote data := by
  constructor
  · intro member
    obtain ⟨byte, _, found⟩ := List.mem_flatMap.mp member
    exact (quoted_byte_clean byte).1 found
  · intro member
    obtain ⟨byte, _, found⟩ := List.mem_flatMap.mp member
    exact (quoted_byte_clean byte).2 found

def knownBlock : Block := Vector.replicate 16 0x41
def adminBlock : Block := Cryptopals.AES128.fromHex "3b61646d696e3d747275653b4141414141"

set_option maxRecDepth 100000 in
theorem forged_admin_marker (key previous : Block) :
    (decryptBlock key (xorBlock previous (xorBlock knownBlock adminBlock))
      (Cryptopals.AES128.encrypt key (xorBlock knownBlock previous))).toList.take 12 =
        Cryptopals.SingleByteXor.ascii ";admin=true;" := by
  rw [chosen_plaintext_forgery]
  decide +kernel

def run : IO Unit := IO.println "CBC: previous ciphertext XOR delta gives next plaintext XOR delta."

end Cryptopals.BitflipAttack
