import Solution2_10
import Solution3_19

/-! Concrete AES-CBC equations for IV=key; retained final blocks preserve padding. -/
namespace Cryptopals.IVKey
open Cryptopals.FixedXor Cryptopals.CBC

def recovered (first third delta : Block) : Block :=
  xorBlock (xorBlock first third) delta

theorem recover_key_equation (key ciphertext delta : Block) :
    recovered (xorBlock (Cryptopals.AES128.decrypt key ciphertext) key)
      (xorBlock (Cryptopals.AES128.decrypt key ciphertext) delta) delta = key := by
  apply Vector.ext
  intro index bound
  simp only [recovered, xorBlock, Vector.getElem_zipWith]
  rw [BitVec.xor_comm (Cryptopals.AES128.decrypt key ciphertext)[index] key[index],
    BitVec.xor_comm (Cryptopals.AES128.decrypt key ciphertext)[index] delta[index],
    Cryptopals.CTRSubstitution.reused_stream_cancels, xor_twice]

theorem forged_cbc_recovers (key first delta tail₁ tail₂ : Block) :
    recovered
      ((decrypt key key [first, delta, first, tail₁, tail₂]).getD 0 (Vector.replicate 16 0))
      ((decrypt key key [first, delta, first, tail₁, tail₂]).getD 2 (Vector.replicate 16 0))
      delta = key := by
  simpa only [decrypt, List.getD_cons_zero, List.getD_cons_succ] using
    recover_key_equation key first delta

theorem final_plaintext_preserved (key iv a b c tail₁ tail₂ delta : Block) :
    (decrypt key key [a, delta, a, tail₁, tail₂]).getD 4 (Vector.replicate 16 0) =
      (decrypt key iv [a, b, c, tail₁, tail₂]).getD 4 (Vector.replicate 16 0) := by
  simp only [decrypt, List.getD_cons_zero, List.getD_cons_succ]

set_option maxRecDepth 100000 in
theorem high_bit_flip_forces_error (byte : Byte) :
    byte.toNat ≥ 128 ∨ (byte ^^^ 0x80).toNat ≥ 128 := by
  have finite : ∀ value : Fin 256,
      (BitVec.ofFin value : Byte).toNat ≥ 128 ∨ ((BitVec.ofFin value : Byte) ^^^ 0x80).toNat ≥ 128 := by decide
  exact finite byte.toFin

def run : IO Unit := IO.println "CBC IV=key: P1 XOR P3 XOR delta recovers the private AES key."
end Cryptopals.IVKey
