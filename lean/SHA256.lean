import MerkleDamgard
import Solution1_3

/-! The FIPS 180-4 SHA-256 schedule and compression, and RFC 2104 HMAC.
    Values and byte layouts mirror the explicit Python/C# implementations. -/
namespace Cryptopals.SHA256
open Cryptopals.MerkleDamgard Cryptopals.FixedXor
abbrev State := Vector Word 8

def initial : State := ⟨#[0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], by rfl⟩

def constants : Vector Word 64 := ⟨#[
  0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
  0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
  0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
  0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
  0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
  0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
  0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
  0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2
], by rfl⟩

def smallZero (word : Word) : Word :=
  word.rotateRight 7 ^^^ word.rotateRight 18 ^^^ (word >>> 3)
def smallOne (word : Word) : Word :=
  word.rotateRight 17 ^^^ word.rotateRight 19 ^^^ (word >>> 10)
def largeZero (word : Word) : Word :=
  word.rotateRight 2 ^^^ word.rotateRight 13 ^^^ word.rotateRight 22
def largeOne (word : Word) : Word :=
  word.rotateRight 6 ^^^ word.rotateRight 11 ^^^ word.rotateRight 25

def expand (values : List Word) : List Word :=
  let n := values.length
  values ++ [values.getD (n-16) 0 + smallZero (values.getD (n-15) 0) +
    values.getD (n-7) 0 + smallOne (values.getD (n-2) 0)]
def schedule (block : Block) : List Word :=
  (List.range 48).foldl (fun values _ => expand values) (words true block).toList

def round (state : State) (index : Nat) (word : Word) : State :=
  let a := state[0]; let b := state[1]; let c := state[2]; let d := state[3]
  let e := state[4]; let f := state[5]; let g := state[6]; let h := state[7]
  let choice := (e &&& f) ^^^ ((~~~ e) &&& g)
  let majority := (a &&& b) ^^^ (a &&& c) ^^^ (b &&& c)
  let first := h + largeOne e + choice + constants[index % 64] + word
  let second := largeZero a + majority
  ⟨#[first + second, a, b, c, d + first, e, f, g], by rfl⟩

def compress (state : State) (block : Block) : State :=
  let final := ((List.range 64).zip (schedule block)).foldl
    (fun current entry => round current entry.1 entry.2) state
  state.zipWith (· + ·) final

def digest (message : List Byte) : State :=
  process compress initial (paddedBlocks true message)

def wordBytes (word : Word) : List Byte :=
  (List.range 4).map fun index => BitVec.ofNat 8 (word.toNat >>> (8 * (3 - index)))
def stateBytes (state : State) : List Byte :=
  wordBytes state[0] ++ wordBytes state[1] ++ wordBytes state[2] ++ wordBytes state[3] ++
  wordBytes state[4] ++ wordBytes state[5] ++ wordBytes state[6] ++ wordBytes state[7]
def hashBytes (message : List Byte) : List Byte := stateBytes (digest message)

def padKey (key : List Byte) : List Byte :=
  let normalized := if key.length > 64 then hashBytes key else key
  (List.range 64).map fun index => normalized.getD index 0
def hmac (key message : List Byte) : List Byte :=
  let block := padKey key
  let inner := block.map (· ^^^ (0x36 : Byte))
  let outer := block.map (· ^^^ (0x5c : Byte))
  hashBytes (outer ++ hashBytes (inner ++ message))

/-- All 48 schedule expansions produce exactly 64 words. -/
theorem expansion_length (values : List Word) :
    (expand values).length = values.length + 1 := by simp [expand]
theorem hash_length (message : List Byte) : (hashBytes message).length = 32 := by
  simp [hashBytes, stateBytes, wordBytes]
theorem hmac_length (key message : List Byte) : (hmac key message).length = 32 := by
  exact hash_length _

def abc : List Byte := Cryptopals.SingleByteXor.ascii "abc"
def abcDigest : State := ⟨#[0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223,
  0xb00361a3, 0x96177a9c, 0xb410ff61, 0xf20015ad], by rfl⟩
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem abc_known_answer : digest abc = abcDigest := by decide +kernel

def rfcKey : List Byte := List.replicate 20 0x0b
def rfcMessage : List Byte := Cryptopals.SingleByteXor.ascii "Hi There"
def rfcTag : List Byte := [
  0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
  0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7]
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem rfc4231_case1 : hmac rfcKey rfcMessage = rfcTag := by decide +kernel

end Cryptopals.SHA256
