import RC4L1Z16Chunk00
import RC4L1Z16Chunk10
import RC4L1Z16Chunk20
import RC4L1Z16Chunk30
import RC4L1Z16Chunk40
import RC4L1Z16Chunk50
import RC4L1Z16Chunk60
import RC4L1Z16Chunk70
import RC4L1Z16Chunk80
import RC4L1Z16Chunk90
import RC4L1Z16ChunkA0
import RC4L1Z16ChunkB0
import RC4L1Z16ChunkC0
import RC4L1Z16ChunkD0
import RC4L1Z16ChunkE0
import RC4L1Z16ChunkF0
import RC4L1Z32Chunk00
import RC4L1Z32Chunk10
import RC4L1Z32Chunk20
import RC4L1Z32Chunk30
import RC4L1Z32Chunk40
import RC4L1Z32Chunk50
import RC4L1Z32Chunk60
import RC4L1Z32Chunk70
import RC4L1Z32Chunk80
import RC4L1Z32Chunk90
import RC4L1Z32ChunkA0
import RC4L1Z32ChunkB0
import RC4L1Z32ChunkC0
import RC4L1Z32ChunkD0
import RC4L1Z32ChunkE0
import RC4L1Z32ChunkF0

set_option maxRecDepth 8192
set_option maxHeartbeats 0

/-! Kernel-checked maxima for every XOR shift of the published z16/z32
    empirical count rows. The table's relationship to the actual RC4
    keyspace is a separate statistical premise. -/
namespace Cryptopals.RC4ReferenceL1

open Cryptopals.RC4ReferenceL1Core

abbrev Byte := Fin 256

private def block (delta : Byte) : Fin 16 :=
  ⟨delta.val / 16, by omega⟩

private def offset (delta : Byte) : Fin 16 :=
  ⟨delta.val % 16, by omega⟩

private theorem reconstruct (delta : Byte) :
    (⟨16 * (block delta).val + (offset delta).val, by omega⟩ : Byte) =
      delta := by
  apply Fin.ext
  simp [block, offset]
  omega

private theorem z16_block (choice offset : Fin 16) :
    xorL1 RC4ReferenceCounts.z16Count
      ⟨16 * choice.val + offset.val, by omega⟩ ≤ 52922596252 := by
  fin_cases choice
  all_goals dsimp only
  case «0» =>
    have idx :
        (⟨16 * 0 + offset.val, by omega⟩ : Byte) =
          ⟨0 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 0 + offset.val = 0 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16Chunk00.bound offset
  case «1» =>
    have idx :
        (⟨16 * 1 + offset.val, by omega⟩ : Byte) =
          ⟨16 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 1 + offset.val = 16 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16Chunk10.bound offset
  case «2» =>
    have idx :
        (⟨16 * 2 + offset.val, by omega⟩ : Byte) =
          ⟨32 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 2 + offset.val = 32 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16Chunk20.bound offset
  case «3» =>
    have idx :
        (⟨16 * 3 + offset.val, by omega⟩ : Byte) =
          ⟨48 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 3 + offset.val = 48 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16Chunk30.bound offset
  case «4» =>
    have idx :
        (⟨16 * 4 + offset.val, by omega⟩ : Byte) =
          ⟨64 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 4 + offset.val = 64 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16Chunk40.bound offset
  case «5» =>
    have idx :
        (⟨16 * 5 + offset.val, by omega⟩ : Byte) =
          ⟨80 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 5 + offset.val = 80 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16Chunk50.bound offset
  case «6» =>
    have idx :
        (⟨16 * 6 + offset.val, by omega⟩ : Byte) =
          ⟨96 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 6 + offset.val = 96 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16Chunk60.bound offset
  case «7» =>
    have idx :
        (⟨16 * 7 + offset.val, by omega⟩ : Byte) =
          ⟨112 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 7 + offset.val = 112 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16Chunk70.bound offset
  case «8» =>
    have idx :
        (⟨16 * 8 + offset.val, by omega⟩ : Byte) =
          ⟨128 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 8 + offset.val = 128 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16Chunk80.bound offset
  case «9» =>
    have idx :
        (⟨16 * 9 + offset.val, by omega⟩ : Byte) =
          ⟨144 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 9 + offset.val = 144 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16Chunk90.bound offset
  case «10» =>
    have idx :
        (⟨16 * 10 + offset.val, by omega⟩ : Byte) =
          ⟨160 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 10 + offset.val = 160 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16ChunkA0.bound offset
  case «11» =>
    have idx :
        (⟨16 * 11 + offset.val, by omega⟩ : Byte) =
          ⟨176 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 11 + offset.val = 176 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16ChunkB0.bound offset
  case «12» =>
    have idx :
        (⟨16 * 12 + offset.val, by omega⟩ : Byte) =
          ⟨192 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 12 + offset.val = 192 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16ChunkC0.bound offset
  case «13» =>
    have idx :
        (⟨16 * 13 + offset.val, by omega⟩ : Byte) =
          ⟨208 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 13 + offset.val = 208 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16ChunkD0.bound offset
  case «14» =>
    have idx :
        (⟨16 * 14 + offset.val, by omega⟩ : Byte) =
          ⟨224 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 14 + offset.val = 224 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16ChunkE0.bound offset
  case «15» =>
    have idx :
        (⟨16 * 15 + offset.val, by omega⟩ : Byte) =
          ⟨240 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 15 + offset.val = 240 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z16ChunkF0.bound offset

private theorem z32_block (choice offset : Fin 16) :
    xorL1 RC4ReferenceCounts.z32Count
      ⟨16 * choice.val + offset.val, by omega⟩ ≤ 44877119684 := by
  fin_cases choice
  all_goals dsimp only
  case «0» =>
    have idx :
        (⟨16 * 0 + offset.val, by omega⟩ : Byte) =
          ⟨0 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 0 + offset.val = 0 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32Chunk00.bound offset
  case «1» =>
    have idx :
        (⟨16 * 1 + offset.val, by omega⟩ : Byte) =
          ⟨16 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 1 + offset.val = 16 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32Chunk10.bound offset
  case «2» =>
    have idx :
        (⟨16 * 2 + offset.val, by omega⟩ : Byte) =
          ⟨32 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 2 + offset.val = 32 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32Chunk20.bound offset
  case «3» =>
    have idx :
        (⟨16 * 3 + offset.val, by omega⟩ : Byte) =
          ⟨48 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 3 + offset.val = 48 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32Chunk30.bound offset
  case «4» =>
    have idx :
        (⟨16 * 4 + offset.val, by omega⟩ : Byte) =
          ⟨64 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 4 + offset.val = 64 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32Chunk40.bound offset
  case «5» =>
    have idx :
        (⟨16 * 5 + offset.val, by omega⟩ : Byte) =
          ⟨80 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 5 + offset.val = 80 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32Chunk50.bound offset
  case «6» =>
    have idx :
        (⟨16 * 6 + offset.val, by omega⟩ : Byte) =
          ⟨96 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 6 + offset.val = 96 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32Chunk60.bound offset
  case «7» =>
    have idx :
        (⟨16 * 7 + offset.val, by omega⟩ : Byte) =
          ⟨112 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 7 + offset.val = 112 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32Chunk70.bound offset
  case «8» =>
    have idx :
        (⟨16 * 8 + offset.val, by omega⟩ : Byte) =
          ⟨128 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 8 + offset.val = 128 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32Chunk80.bound offset
  case «9» =>
    have idx :
        (⟨16 * 9 + offset.val, by omega⟩ : Byte) =
          ⟨144 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 9 + offset.val = 144 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32Chunk90.bound offset
  case «10» =>
    have idx :
        (⟨16 * 10 + offset.val, by omega⟩ : Byte) =
          ⟨160 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 10 + offset.val = 160 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32ChunkA0.bound offset
  case «11» =>
    have idx :
        (⟨16 * 11 + offset.val, by omega⟩ : Byte) =
          ⟨176 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 11 + offset.val = 176 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32ChunkB0.bound offset
  case «12» =>
    have idx :
        (⟨16 * 12 + offset.val, by omega⟩ : Byte) =
          ⟨192 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 12 + offset.val = 192 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32ChunkC0.bound offset
  case «13» =>
    have idx :
        (⟨16 * 13 + offset.val, by omega⟩ : Byte) =
          ⟨208 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 13 + offset.val = 208 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32ChunkD0.bound offset
  case «14» =>
    have idx :
        (⟨16 * 14 + offset.val, by omega⟩ : Byte) =
          ⟨224 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 14 + offset.val = 224 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32ChunkE0.bound offset
  case «15» =>
    have idx :
        (⟨16 * 15 + offset.val, by omega⟩ : Byte) =
          ⟨240 + offset.val, by omega⟩ := by
      apply Fin.ext
      change 16 * 15 + offset.val = 240 + offset.val
      omega
    rw [idx]
    exact Cryptopals.RC4L1Z32ChunkF0.bound offset

theorem z16_l1_bound (delta : Byte) :
    xorL1 RC4ReferenceCounts.z16Count delta ≤ 52922596252 := by
  have h := z16_block (block delta) (offset delta)
  rw [reconstruct] at h
  exact h

theorem z32_l1_bound (delta : Byte) :
    xorL1 RC4ReferenceCounts.z32Count delta ≤ 44877119684 := by
  have h := z32_block (block delta) (offset delta)
  rw [reconstruct] at h
  exact h

end Cryptopals.RC4ReferenceL1
