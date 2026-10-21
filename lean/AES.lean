import AESLinear

/-! Concrete AES-128 rounds and key expansion in FIPS 197 column-major order.
The kernel verifies inverse transformations; no cipher-inverse axiom is introduced. -/
set_option maxRecDepth 100000

namespace Cryptopals.AES128
open Cryptopals.FixedXor

abbrev State := Vector Byte 16

def sboxTable : Vector Byte 256 :=
  ⟨#[
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
  ], by decide⟩

def invSboxTable : Vector Byte 256 :=
  ⟨#[
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
  ], by decide⟩

def sbox (value : Byte) : Byte := sboxTable.get value.toFin
def invSbox (value : Byte) : Byte := invSboxTable.get value.toFin

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem invSbox_sbox (value : Byte) : invSbox (sbox value) = value := by
  have all : ∀ value : Fin 256, invSbox (sbox (BitVec.ofFin value)) = BitVec.ofFin value := by decide
  exact all value.toFin


def row (column : Column) (index : Fin 4) : Byte :=
  match index.val with
  | 0 => column.1
  | 1 => column.2.1
  | 2 => column.2.2.1
  | _ => column.2.2.2

def column (state : State) (index : Fin 4) : Column :=
  (state[4 * index.val], state[4 * index.val + 1],
   state[4 * index.val + 2], state[4 * index.val + 3])

def applyColumns (f : Column → Column) (state : State) : State :=
  Vector.ofFn fun i =>
    row (f (column state ⟨i.val / 4, by omega⟩)) ⟨i.val % 4, by omega⟩

theorem column_apply (f : Column → Column) (state : State) (index : Fin 4) :
    column (applyColumns f state) index = f (column state index) := by
  rcases index with ⟨i, hi⟩
  have range : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
  rcases range with rfl | rfl | rfl | rfl <;> simp [column, applyColumns, row]

theorem applyColumns_inverse (f g : Column → Column)
    (inverse : ∀ c, g (f c) = c) (state : State) :
    applyColumns g (applyColumns f state) = state := by
  apply Vector.ext
  intro i hi
  simp only [applyColumns, Vector.getElem_ofFn]
  erw [column_apply, inverse]
  have range : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 := by omega
  rcases range with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp [row, column]

def mixColumns := applyColumns mixColumn
def invMixColumns := applyColumns invMixColumn

theorem invMixColumns_mixColumns (state : State) :
    invMixColumns (mixColumns state) = state :=
  applyColumns_inverse mixColumn invMixColumn invMixColumn_mixColumn state

def subBytes (state : State) := state.map sbox
def invSubBytes (state : State) := state.map invSbox

theorem invSubBytes_subBytes (state : State) : invSubBytes (subBytes state) = state := by
  simp [subBytes, invSubBytes, Vector.map_map, Function.comp_def, invSbox_sbox]

def shiftRows (state : State) : State :=
  Vector.ofFn fun i =>
    state[i.val % 4 + 4 * ((i.val / 4 + i.val % 4) % 4)]

def invShiftRows (state : State) : State :=
  Vector.ofFn fun i =>
    state[i.val % 4 + 4 * ((i.val / 4 + 4 - i.val % 4) % 4)]

theorem invShiftRows_shiftRows (state : State) :
    invShiftRows (shiftRows state) = state := by
  apply Vector.ext
  intro i hi
  have range : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 := by omega
  rcases range with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp [shiftRows, invShiftRows]

def addRoundKey (state key : State) : State := state.zipWith (· ^^^ ·) key

theorem addRoundKey_twice (state key : State) :
    addRoundKey (addRoundKey state key) key = state := by
  apply Vector.ext
  intro i hi
  simp [addRoundKey, xor_twice]

def round (key state : State) : State :=
  addRoundKey (mixColumns (shiftRows (subBytes state))) key

def invRound (key state : State) : State :=
  invSubBytes (invShiftRows (invMixColumns (addRoundKey state key)))

theorem invRound_round (key state : State) : invRound key (round key state) = state := by
  simp [invRound, round, addRoundKey_twice, invMixColumns_mixColumns,
    invShiftRows_shiftRows, invSubBytes_subBytes]

def rounds : List State → State → State
  | [], state => state
  | key :: rest, state => rounds rest (round key state)

def invRounds : List State → State → State
  | [], state => state
  | key :: rest, state => invRound key (invRounds rest state)

theorem invRounds_rounds (keys : List State) (state : State) :
    invRounds keys (rounds keys state) = state := by
  induction keys generalizing state with
  | nil => rfl
  | cons key rest ih => simp [rounds, invRounds, ih, invRound_round]

def nextKey (previous : State) (constant : Byte) : State :=
  Vector.ofFn fun i =>
    let r := i.val % 4
    let rotated := sbox previous[12 + (r + 1) % 4]
    let word0 := previous[r] ^^^ rotated ^^^ (if r = 0 then constant else 0)
    match i.val / 4 with
    | 0 => word0
    | 1 => word0 ^^^ previous[r + 4]
    | 2 => word0 ^^^ previous[r + 4] ^^^ previous[r + 8]
    | _ => word0 ^^^ previous[r + 4] ^^^ previous[r + 8] ^^^ previous[r + 12]

def expandKeys : State → List Byte → List State
  | key, [] => [key]
  | key, constant :: rest => key :: expandKeys (nextKey key constant) rest

theorem expandKeys_length (key : State) (constants : List Byte) :
    (expandKeys key constants).length = constants.length + 1 := by
  induction constants generalizing key with
  | nil => rfl
  | cons constant rest ih => simp [expandKeys, ih]

def roundConstants : List Byte := [1, 2, 4, 8, 16, 32, 64, 128, 27, 54]
def schedule (key : State) := expandKeys key roundConstants

theorem schedule_length (key : State) : (schedule key).length = 11 := by
  simp [schedule, expandKeys_length, roundConstants]

def finalRound (key state : State) : State :=
  addRoundKey (shiftRows (subBytes state)) key

def invFinalRound (key state : State) : State :=
  invSubBytes (invShiftRows (addRoundKey state key))

theorem invFinalRound_finalRound (key state : State) :
    invFinalRound key (finalRound key state) = state := by
  simp [invFinalRound, finalRound, addRoundKey_twice, invShiftRows_shiftRows,
    invSubBytes_subBytes]

def encrypt (key plaintext : State) : State :=
  let keys := schedule key
  finalRound (keys.getD 10 key) (rounds (keys.drop 1 |>.take 9) (addRoundKey plaintext key))

def decrypt (key ciphertext : State) : State :=
  let keys := schedule key
  addRoundKey (invRounds (keys.drop 1 |>.take 9)
    (invFinalRound (keys.getD 10 key) ciphertext)) key

theorem decrypt_encrypt (key plaintext : State) : decrypt key (encrypt key plaintext) = plaintext := by
  simp [decrypt, encrypt, invFinalRound_finalRound, invRounds_rounds, addRoundKey_twice]

theorem encrypt_injective (key : State) :
    ∀ a b, encrypt key a = encrypt key b → a = b := by
  intro a b equal
  have decoded := congrArg (decrypt key) equal
  simpa [decrypt_encrypt] using decoded

def fromHex (text : String) : State :=
  Vector.ofFn fun i => ((decode text).getD []).getD i.val 0

def nistKey := fromHex "000102030405060708090a0b0c0d0e0f"
def nistPlaintext := fromHex "00112233445566778899aabbccddeeff"
def nistCiphertext := fromHex "69c4e0d86a7b0430d8cdb78070b4c55a"

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fips197_encrypt : encrypt nistKey nistPlaintext = nistCiphertext := by decide +kernel

theorem fips197_decrypt : decrypt nistKey nistCiphertext = nistPlaintext := by
  rw [← fips197_encrypt, decrypt_encrypt]

end Cryptopals.AES128
