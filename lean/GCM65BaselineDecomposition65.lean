import GCM65ByteEncoding

set_option autoImplicit false

/-! Every source-length baseline ciphertext has the full-block/eight-byte
decomposition required by the checked length-extension identities. -/
namespace Cryptopals.GCM65BaselineDecomposition65

open GCMLengthExtension Cryptopals.TruncatedGCM

def fullBlocks : Nat → List UInt8 → List (List UInt8)
  | 0, _ => []
  | count + 1, bytes => bytes.take 16 :: fullBlocks count (bytes.drop 16)

theorem full_blocks_count (count : Nat) (bytes : List UInt8) :
    (fullBlocks count bytes).length = count := by
  induction count generalizing bytes with
  | zero => rfl
  | succ count ih => simp [fullBlocks, ih]

theorem full_blocks_size (count : Nat) (bytes : List UInt8)
    (size : bytes.length = 16 * count + 8) :
    ∀ block ∈ fullBlocks count bytes, block.length = 16 := by
  induction count generalizing bytes with
  | zero => simp [fullBlocks]
  | succ count ih =>
      have first : (bytes.take 16).length = 16 := by
        simp [List.length_take, size]
        omega
      have rest : (bytes.drop 16).length = 16 * count + 8 := by
        simp [List.length_drop, size]
        omega
      intro block member
      rcases List.mem_cons.mp member with same | tail
      · simpa [same] using first
      · exact ih (bytes.drop 16) rest block tail

theorem full_blocks_recombine (count : Nat) (bytes : List UInt8) :
    (fullBlocks count bytes).flatten ++ bytes.drop (16 * count) = bytes := by
  induction count generalizing bytes with
  | zero => simp [fullBlocks]
  | succ count ih =>
      have tail : (bytes.drop 16).drop (16 * count) =
          bytes.drop (16 * (count + 1)) := by
        rw [List.drop_drop]
        congr 1
        omega
      change (bytes.take 16 :: fullBlocks count (bytes.drop 16)).flatten ++
        bytes.drop (16 * (count + 1)) = bytes
      simp only [List.flatten_cons, List.append_assoc]
      rw [← tail, ih]
      exact List.take_append_drop 16 bytes

theorem source_baseline_decomposition (ciphertext : List UInt8)
    (size : ciphertext.length = 16 * messageBlocks - 8) :
    ∃ (full : List (List UInt8)) (half : List UInt8),
      full.length + 1 = messageBlocks ∧
      half.length = 8 ∧
      (∀ block ∈ full, block.length = 16) ∧
      ciphertext = full.flatten ++ half := by
  let count := messageBlocks - 1
  let full := fullBlocks count ciphertext
  let half := ciphertext.drop (16 * count)
  have positive : 0 < messageBlocks := by norm_num [messageBlocks]
  have normalized : ciphertext.length = 16 * count + 8 := by
    dsimp only [count]
    omega
  refine ⟨full, half, ?_, ?_, ?_, ?_⟩
  · dsimp only [full]
    rw [full_blocks_count]
    dsimp only [count]
    omega
  · dsimp only [half]
    simp [List.length_drop, normalized]
  · exact full_blocks_size count ciphertext normalized
  · exact (full_blocks_recombine count ciphertext).symm

/-- The actual byte loop sees the same data blocks before and after the
eight-byte extension, for every baseline ciphertext of the source length. -/
theorem source_baseline_chunks (ciphertext : List UInt8)
    (size : ciphertext.length = 16 * messageBlocks - 8) :
    ∃ (full : List (List UInt8)) (half : List UInt8),
      full.length + 1 = messageBlocks ∧
      half.length = 8 ∧
      (∀ block ∈ full, block.length = 16) ∧
      ciphertext = full.flatten ++ half ∧
      paddedChunks16 messageBlocks ciphertext =
        full ++ [half ++ List.replicate 8 0] ∧
      paddedChunks16 messageBlocks (ciphertext ++ List.replicate 8 0) =
        full ++ [half ++ List.replicate 8 0] := by
  obtain ⟨full, half, count, halfLength, fullLength, input⟩ :=
    source_baseline_decomposition ciphertext size
  have positive : 0 < half.length := by omega
  have bounded : half.length ≤ 16 := by omega
  have padded : padBlock16 (half ++ List.replicate 8 0) =
      half ++ List.replicate 8 0 := by
    simp [padBlock16, halfLength]
  have old : paddedChunks16 messageBlocks ciphertext =
      full ++ [half ++ List.replicate 8 0] := by
    rw [input, ← count, paddedChunks16_full_tail full half positive bounded fullLength]
    rw [pad_half_block_extension half halfLength, padded]
  have new : paddedChunks16 messageBlocks
      (ciphertext ++ List.replicate 8 0) =
      full ++ [half ++ List.replicate 8 0] := by
    rw [input, ← count,
      ← paddedChunks16_zero_extension full half halfLength fullLength]
    rw [paddedChunks16_full_tail full half positive bounded fullLength,
      pad_half_block_extension half halfLength, padded]
  exact ⟨full, half, count, halfLength, fullLength, input, old, new⟩

def sourceLengthDifference (encode : List UInt8 → GF128Bit.Word)
    (word : GF128Bit.Word) (ciphertext : List UInt8) : GF128Bit.Word :=
  GCMNonceReuse.ghashWords word
    ((paddedChunks16 messageBlocks ciphertext).map encode ++
      [encode officialOldLengthBytes]) ^^^
  GCMNonceReuse.ghashWords word
    ((paddedChunks16 messageBlocks (ciphertext ++ List.replicate 8 0)).map encode ++
      [encode officialNewLengthBytes])

/-- The original and extended packet byte loops have the same field-word
length offset on both host encoders, directly from an arbitrary source-length
ciphertext. No pre-split block alignment is assumed by the caller. -/
theorem source_byte_length_difference (word : GF128Bit.Word)
    (ciphertext : List UInt8)
    (size : ciphertext.length = 16 * messageBlocks - 8) :
    sourceLengthDifference pythonBlockToField word ciphertext =
        GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0) word ∧
      sourceLengthDifference csharpBlockToField word ciphertext =
        GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0) word := by
  obtain ⟨full, half, count, halfLength, fullLength, input, _, _⟩ :=
    source_baseline_chunks ciphertext size
  constructor
  · unfold sourceLengthDifference
    rw [input, ← count]
    exact official_python_byte_length_difference word full half halfLength fullLength
  · unfold sourceLengthDifference
    rw [input, ← count]
    exact official_csharp_byte_length_difference word full half halfLength fullLength

end Cryptopals.GCM65BaselineDecomposition65
