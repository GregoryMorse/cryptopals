import Solution1_7

namespace Cryptopals.CBC
open Cryptopals.FixedXor
abbrev Block := Cryptopals.AES128.State

def xorBlock (left right : Block) : Block := left.zipWith (· ^^^ ·) right

theorem xorBlock_twice (value mask : Block) :
    xorBlock (xorBlock value mask) mask = value := by
  apply Vector.ext
  intro index bound
  simp [xorBlock, xor_twice]

theorem xorBlock_comm (left right : Block) : xorBlock left right = xorBlock right left := by
  apply Vector.ext
  intro index bound
  simp [xorBlock, BitVec.xor_comm]

theorem xorBlock_assoc (a b c : Block) :
    xorBlock (xorBlock a b) c = xorBlock a (xorBlock b c) := by
  apply Vector.ext
  intro index bound
  simp [xorBlock, BitVec.xor_assoc]

def encrypt (key iv : Block) : List Block → List Block
  | [] => []
  | plaintext :: rest =>
      let ciphertext := Cryptopals.AES128.encrypt key (xorBlock plaintext iv)
      ciphertext :: encrypt key ciphertext rest

def decrypt (key iv : Block) : List Block → List Block
  | [] => []
  | ciphertext :: rest =>
      xorBlock (Cryptopals.AES128.decrypt key ciphertext) iv :: decrypt key ciphertext rest

theorem decrypt_encrypt (key iv : Block) (plaintext : List Block) :
    decrypt key iv (encrypt key iv plaintext) = plaintext := by
  induction plaintext generalizing iv with
  | nil => rfl
  | cons first rest ih =>
      simp [encrypt, decrypt, Cryptopals.AES128.decrypt_encrypt, xorBlock_twice, ih]

theorem encrypt_length (key iv : Block) (plaintext : List Block) :
    (encrypt key iv plaintext).length = plaintext.length := by
  induction plaintext generalizing iv with
  | nil => rfl
  | cons first rest ih => simp [encrypt, ih]

theorem decrypt_length (key iv : Block) (ciphertext : List Block) :
    (decrypt key iv ciphertext).length = ciphertext.length := by
  induction ciphertext generalizing iv with
  | nil => rfl
  | cons first rest ih => simp [decrypt, ih]

def nistKey := Cryptopals.AES128.fromHex "2b7e151628aed2a6abf7158809cf4f3c"
def nistIV := Cryptopals.AES128.fromHex "000102030405060708090a0b0c0d0e0f"
def nistPlaintext := Cryptopals.AES128.fromHex "6bc1bee22e409f96e93d7e117393172a"
def nistCiphertext := Cryptopals.AES128.fromHex "7649abac8119b246cee98e9b12e9197d"

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem nist_cbc_vector : encrypt nistKey nistIV [nistPlaintext] = [nistCiphertext] := by decide +kernel

theorem nist_cbc_decrypt : decrypt nistKey nistIV [nistCiphertext] = [nistPlaintext] := by
  rw [← nist_cbc_vector, decrypt_encrypt]

def run : IO Unit :=
  IO.println s!"CBC plaintext: {encode ((decrypt nistKey nistIV [nistCiphertext]).flatMap Vector.toList)}"

end Cryptopals.CBC
