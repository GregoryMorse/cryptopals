import Mathlib.Data.Fin.Init
import Mathlib.Logic.Equiv.Basic

/-! The RC4 key schedule and keystream generator, with the state permutation
    represented by an equivalence so every transition preserves bijectivity. -/
namespace Cryptopals.RC4Core

abbrev Byte := Fin 256
abbrev Key := Fin 16 → Byte

structure State where
  i : Byte
  j : Byte
  permutation : Equiv.Perm Byte

/-- Swap the entries at two indices of an RC4 permutation. -/
def swapEntries (permutation : Equiv.Perm Byte) (left right : Byte) :
    Equiv.Perm Byte :=
  (Equiv.swap left right).trans permutation

theorem swapEntries_apply_left (permutation : Equiv.Perm Byte)
    (left right : Byte) :
    swapEntries permutation left right left = permutation right := by
  simp [swapEntries]

theorem swapEntries_apply_right (permutation : Equiv.Perm Byte)
    (left right : Byte) :
    swapEntries permutation left right right = permutation left := by
  simp [swapEntries]

/-- Run the first `rounds` of RC4 KSA. The `Fin` arithmetic is modulo 256. -/
def keySchedule (key : Key) : ℕ → Byte × Equiv.Perm Byte
  | 0 => (0, Equiv.refl Byte)
  | rounds + 1 =>
      let (j, permutation) := keySchedule key rounds
      let i := Fin.ofNat 256 rounds
      let nextJ := j + permutation i + key (Fin.ofNat 16 rounds)
      (nextJ, swapEntries permutation i nextJ)

def initialState (key : Key) : State :=
  { i := 0, j := 0, permutation := (keySchedule key 256).2 }

/-- One RC4 PRGA step and its output byte. -/
def step (state : State) : State × Byte :=
  let nextI := state.i + 1
  let nextJ := state.j + state.permutation nextI
  let nextPermutation := swapEntries state.permutation nextI nextJ
  let output := nextPermutation (nextPermutation nextI + nextPermutation nextJ)
  ({ i := nextI, j := nextJ, permutation := nextPermutation }, output)

def advance : State → ℕ → State
  | state, 0 => state
  | state, rounds + 1 => advance (step state).1 rounds

/-- Zero-based keystream position. z16 is position 15, z32 is position 31. -/
def keyByte (key : Key) (position : ℕ) : Byte :=
  (step (advance (initialState key) position)).2

def stream : State → ℕ → List Byte
  | _, 0 => []
  | state, length + 1 =>
      let (nextState, output) := step state
      output :: stream nextState length

theorem stream_length (state : State) (length : ℕ) :
    (stream state length).length = length := by
  induction length generalizing state with
  | zero => rfl
  | succ length ih =>
      simp [stream, ih]

/-- The finite stream and random-access `keyByte` use the same PRGA step. -/
theorem stream_succ (state : State) (length : ℕ) :
    stream state (length + 1) =
      stream state length ++ [(step (advance state length)).2] := by
  induction length generalizing state with
  | zero => simp [stream, advance]
  | succ length ih =>
      simp only [stream, advance]
      exact congrArg ((step state).2 :: ·) (ih (step state).1)

theorem stream_position (key : Key) (position : ℕ) :
    (stream (initialState key) (position + 1))[position]? =
      some (keyByte key position) := by
  rw [stream_succ]
  simp [stream_length, keyByte]

def encryptByte (key : Key) (position : ℕ) (plaintext : Byte) : Byte :=
  plaintext ^^^ keyByte key position

theorem xor_left_twice (left right : Byte) :
    left ^^^ (left ^^^ right) = right := by
  rw [← Fin.xor_assoc (by decide : 256 = 2 ^ 8)]
  rw [Fin.xor_self, Fin.xor_comm]
  simp

theorem decryptByte_encryptByte (key : Key) (position : ℕ)
    (plaintext : Byte) :
    encryptByte key position plaintext ^^^ keyByte key position = plaintext := by
  simp [encryptByte, Fin.xor_assoc (by decide : 256 = 2 ^ 8)]

/-- A ciphertext byte is a translated keystream byte, with an exact inverse
    for every plaintext and candidate ciphertext value. -/
theorem encryptByte_eq_iff_keyByte_eq (key : Key) (position : ℕ)
    (plaintext ciphertext : Byte) :
    encryptByte key position plaintext = ciphertext ↔
      keyByte key position = plaintext ^^^ ciphertext := by
  constructor
  · intro h
    have hx := congrArg (fun value : Byte => plaintext ^^^ value) h
    simpa only [encryptByte, xor_left_twice] using hx
  · intro h
    rw [encryptByte, h]
    exact xor_left_twice plaintext ciphertext

theorem keySchedule_starts_canonical (key : Key) :
    (keySchedule key 0).2 = Equiv.refl Byte := rfl

theorem initialState_indices_zero (key : Key) :
    (initialState key).i = 0 ∧ (initialState key).j = 0 := by
  simp [initialState]

def referenceKey : Key := fun i => Fin.ofNat 256 (i.val + 1)

def referenceFirst32 : List Nat :=
  [0x9a, 0xc7, 0xcc, 0x9a, 0x60, 0x9d, 0x1e, 0xf7,
   0xb2, 0x93, 0x28, 0x99, 0xcd, 0xe4, 0x1b, 0x97,
   0x52, 0x48, 0xc4, 0x95, 0x90, 0x14, 0x12, 0x6a,
   0x6e, 0x8a, 0x84, 0xf1, 0x1d, 0x1a, 0x9e, 0x1c]

def run : IO Unit := do
  if ((stream (initialState referenceKey) 32).map Fin.val) != referenceFirst32 ||
      (keyByte referenceKey 15).val != 151 ||
      (keyByte referenceKey 31).val != 28 then
    throw <| IO.userError "RC4 RFC 6229 128-bit vector disagrees"
  IO.println "RC4 core: RFC 6229 128-bit first-32-byte vector passed"

end Cryptopals.RC4Core
