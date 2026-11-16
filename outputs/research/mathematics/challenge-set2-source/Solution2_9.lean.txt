import Solution1_3

namespace Cryptopals.PKCS7
open Cryptopals.FixedXor Cryptopals.SingleByteXor

def validSize (size : Nat) : Prop := 0 < size ∧ size < 256
instance (size : Nat) : Decidable (validSize size) := inferInstanceAs (Decidable (0 < size ∧ size < 256))

def paddingCount (size length : Nat) : Nat := size - length % size

def padded (size : Nat) (data : List Byte) : List Byte :=
  data ++ List.replicate (paddingCount size data.length)
    (BitVec.ofNat 8 (paddingCount size data.length))

def pad (size : Nat) (data : List Byte) : Option (List Byte) :=
  if validSize size then some (padded size data) else none

theorem paddingCount_bounds (size length : Nat) (positive : 0 < size) :
    0 < paddingCount size length ∧ paddingCount size length ≤ size := by
  have remainder := Nat.mod_lt length positive
  unfold paddingCount
  omega

theorem paddingCount_fits_byte (size length : Nat) (valid : validSize size) :
    paddingCount size length < 256 := by
  have bounds := paddingCount_bounds size length valid.1
  exact Nat.lt_of_le_of_lt bounds.2 valid.2

theorem padded_length (size : Nat) (data : List Byte) :
    (padded size data).length = data.length + paddingCount size data.length := by
  simp [padded]

theorem padded_aligned (size : Nat) (data : List Byte) (positive : 0 < size) :
    (padded size data).length % size = 0 := by
  rw [padded_length]
  have bounds := paddingCount_bounds size data.length positive
  have division : data.length / size * size + data.length % size = data.length := by
    simpa [Nat.mul_comm] using Nat.div_add_mod data.length size
  have length : data.length + paddingCount size data.length =
      (data.length / size + 1) * size := by
    simp only [Nat.add_mul, Nat.one_mul]
    unfold paddingCount at *
    omega
  rw [length]
  simp

theorem full_block_padding (size length : Nat) (aligned : length % size = 0) :
    paddingCount size length = size := by simp [paddingCount, aligned]

theorem padded_suffix (size : Nat) (data : List Byte) :
    (padded size data).drop data.length =
      List.replicate (paddingCount size data.length) (BitVec.ofNat 8 (paddingCount size data.length)) := by
  exact List.drop_append_length

theorem rejects_invalid_size (size : Nat) (data : List Byte) (invalid : ¬validSize size) :
    pad size data = none := by simp [pad, invalid]

theorem challenge9_correct :
    pad 20 (ascii "YELLOW SUBMARINE") =
      some (ascii "YELLOW SUBMARINE" ++ List.replicate 4 0x04) := by decide

def run : IO Unit := do
  match pad 20 (ascii "YELLOW SUBMARINE") with
  | some answer => IO.println (encode answer)
  | none => throw (IO.userError "Invalid PKCS#7 block size")

end Cryptopals.PKCS7
