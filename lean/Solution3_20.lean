import Solution3_19

/-! Common-length ciphertext rows are a repeating-mask XOR instance. -/
namespace Cryptopals.CTRStatistics
open Cryptopals.FixedXor Cryptopals.CTR Cryptopals.CTRSubstitution

def transpose (rows : List (List Byte)) (position : Nat) : List Byte :=
  rows.map fun row => row.getD position 0

def encryptRows (stream : Nat → Byte) (rows : List (List Byte)) : List (List Byte) :=
  rows.map (applyStream stream 0)

theorem applyStream_getD (stream : Nat → Byte) (offset : Nat)
    (row : List Byte) (position : Nat) (inside : position < row.length) :
    (applyStream stream offset row).getD position 0 =
      row.getD position 0 ^^^ stream (offset + position) := by
  induction row generalizing offset position with
  | nil => simp at inside
  | cons first rest ih =>
      cases position with
      | zero => simp [applyStream]
      | succ position =>
          have later : position < rest.length := by simpa using inside
          simpa [applyStream, List.getD_cons_succ, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]
            using ih (offset + 1) position later

theorem transpose_reduces_to_single_byte (stream : Nat → Byte)
    (rows : List (List Byte)) (position : Nat)
    (inside : ∀ row ∈ rows, position < row.length) :
    transpose (encryptRows stream rows) position =
      Cryptopals.SingleByteXor.singleByteXor (transpose rows position) (stream position) := by
  simp only [transpose, encryptRows, Cryptopals.SingleByteXor.singleByteXor,
    List.map_map, Function.comp_def]
  apply List.map_congr_left
  intro row member
  simpa using applyStream_getD stream 0 row position (inside row member)

theorem recover_common_column_if_unique (stream : Nat → Byte)
    (rows : List (List Byte)) (position : Nat) (first : Bool)
    (inside : ∀ row ∈ rows, position < row.length)
    (unique : ∀ other, other ≠ stream position →
      columnScore first
        (Cryptopals.SingleByteXor.singleByteXor (transpose rows position)
          (stream position)) other <
      columnScore first
        (Cryptopals.SingleByteXor.singleByteXor (transpose rows position)
          (stream position)) (stream position)) :
    estimate first (transpose (encryptRows stream rows) position) =
      stream position := by
  rw [transpose_reduces_to_single_byte stream rows position inside]
  exact estimate_recovers_unique _ _ _ unique

theorem truncate_to_common_width (width : Nat) (row : List Byte) (enough : width ≤ row.length) :
    (row.take width).length = width := by simp [enough]

theorem applyStream_take (stream : Nat → Byte) (offset width : Nat) (row : List Byte) :
    (applyStream stream offset row).take width = applyStream stream offset (row.take width) := by
  induction row generalizing offset width with
  | nil => simp [applyStream]
  | cons first rest ih =>
      cases width with
      | zero => simp [applyStream]
      | succ width => simp [applyStream, ih]

theorem ciphertext_truncation (stream : Nat → Byte) (width : Nat) (row : List Byte) :
    (applyStream stream 0 row).take width = applyStream stream 0 (row.take width) :=
  applyStream_take _ _ _ _

def run : IO Unit := IO.println "Fixed-nonce CTR: truncate rows, transpose, score every byte mask."

end Cryptopals.CTRStatistics
