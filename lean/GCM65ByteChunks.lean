import Solution8_65

/-! Byte chunking shape of the two host GHASH loops for Challenge 65. -/
namespace Cryptopals.GCMLengthExtension

/-- Fuel bounds the number of emitted blocks. With fuel at least the block
count, this is the source `range(0,len,16)` / `offset += 16` loop. -/
def paddedChunks16 : Nat → List UInt8 → List (List UInt8)
  | 0, _ => []
  | _ + 1, [] => []
  | fuel + 1, bytes =>
      padBlock16 (bytes.take 16) :: paddedChunks16 fuel (bytes.drop 16)

theorem paddedChunks16_one_tail (last : List UInt8)
    (positive : 0 < last.length) (bounded : last.length ≤ 16) :
    paddedChunks16 1 last = [padBlock16 last] := by
  have nonempty : last ≠ [] := by
    intro empty
    simp [empty] at positive
  have take : last.take 16 = last := List.take_of_length_le bounded
  simp [paddedChunks16, take]

theorem paddedChunks16_aligned_cons (block rest : List UInt8)
    (length : block.length = 16) (fuel : Nat) :
    paddedChunks16 (fuel + 1) (block ++ rest) =
      block :: paddedChunks16 fuel rest := by
  have nonempty : block ++ rest ≠ [] := by
    intro empty
    have : block = [] := by simpa using congrArg (List.take block.length) empty
    simp [this] at length
  simp [paddedChunks16, length, padBlock16]

/-- The source byte loop on an aligned prefix followed by a nonempty final
block of at most sixteen bytes emits the full blocks and one padded block. -/
theorem paddedChunks16_full_tail (full : List (List UInt8))
    (last : List UInt8) (positive : 0 < last.length)
    (bounded : last.length ≤ 16)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    paddedChunks16 (full.length + 1) (full.flatten ++ last) =
      full ++ [padBlock16 last] := by
  induction full with
  | nil => simpa using paddedChunks16_one_tail last positive bounded
  | cons block rest inductionHypothesis =>
      have blockLength : block.length = 16 :=
        fullLength block (by simp)
      have restLength : ∀ item ∈ rest, item.length = 16 := by
        intro item membership
        exact fullLength item (by simp [membership])
      have tail := inductionHypothesis restLength
      simpa only [List.length_cons, List.flatten_cons, List.cons_append,
        List.append_assoc] using
        (paddedChunks16_aligned_cons block (rest.flatten ++ last)
          blockLength (rest.length + 1)).trans (congrArg (block :: ·) tail)

/-- Adding the eight bytes that the source loop would have supplied as zero
padding leaves the complete sequence of GHASH data blocks unchanged. -/
theorem paddedChunks16_zero_extension (full : List (List UInt8))
    (half : List UInt8) (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    paddedChunks16 (full.length + 1) (full.flatten ++ half) =
      paddedChunks16 (full.length + 1)
        (full.flatten ++ half ++ List.replicate 8 0) := by
  have halfPositive : 0 < half.length := by omega
  have halfBounded : half.length ≤ 16 := by omega
  rw [paddedChunks16_full_tail full half halfPositive halfBounded fullLength]
  have extendedLength : (half ++ List.replicate 8 (0 : UInt8)).length = 16 := by
    simp [halfLength]
  have fullExtended := paddedChunks16_full_tail full
    (half ++ List.replicate 8 0) (by omega) (by omega) fullLength
  rw [← List.append_assoc] at fullExtended
  rw [fullExtended, pad_half_block_extension half halfLength]

/-- The byte-loop equality feeds directly into the executable 128-bit GHASH
word theorem, for every block encoder and authentication key. -/
theorem source_chunked_length_difference
    (encode : List UInt8 → BitVec 128)
    (h oldLength newLength : BitVec 128)
    (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    GCMNonceReuse.ghashWords h
      ((paddedChunks16 (full.length + 1) (full.flatten ++ half)).map encode ++
        [oldLength]) ^^^
      GCMNonceReuse.ghashWords h
        ((paddedChunks16 (full.length + 1)
          (full.flatten ++ half ++ List.replicate 8 0)).map encode ++
          [newLength]) =
        GF128Bit.multiply (oldLength ^^^ newLength) h := by
  rw [← paddedChunks16_zero_extension full half halfLength fullLength]
  exact ghash_words_length_block_difference h oldLength newLength _

/-- Numeric value of the network-order 16-byte GCM length block. The hosts
emit the two 64-bit bit lengths in big-endian order and convert that block
to polynomial-bit order by reversing its 128 bits. -/
def lengthWord (aadBytes ciphertextBytes : Nat) : BitVec 128 :=
  (BitVec.ofNat 128 (8 * aadBytes) <<< 64) |||
    BitVec.ofNat 128 (8 * ciphertextBytes)

theorem official_length_words :
    lengthWord 0 (16 * 2 ^ 17 - 8) = 0xFFFFC0 ∧
    lengthWord 0 (16 * 2 ^ 17) = 0x1000000 := by decide

theorem official_length_delta :
    GF128Bit.blockToField (lengthWord 0 (16 * 2 ^ 17 - 8)) ^^^
      GF128Bit.blockToField (lengthWord 0 (16 * 2 ^ 17)) =
      GF128Bit.blockToField 0x1FFFFC0 := by decide +kernel

theorem official_chunked_length_difference
    (encode : List UInt8 → BitVec 128) (h : BitVec 128)
    (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    GCMNonceReuse.ghashWords h
      ((paddedChunks16 (full.length + 1) (full.flatten ++ half)).map encode ++
        [GF128Bit.blockToField (lengthWord 0 (16 * 2 ^ 17 - 8))]) ^^^
      GCMNonceReuse.ghashWords h
        ((paddedChunks16 (full.length + 1)
          (full.flatten ++ half ++ List.replicate 8 0)).map encode ++
          [GF128Bit.blockToField (lengthWord 0 (16 * 2 ^ 17))]) =
        GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0) h := by
  rw [← official_length_delta]
  exact source_chunked_length_difference encode h _ _ full half
    halfLength fullLength

end Cryptopals.GCMLengthExtension
