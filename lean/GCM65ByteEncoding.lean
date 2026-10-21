import GCM65ByteChunks
import GF128Bytes

/-! Connect the Challenge 65 chunk theorem to the literal Python and C#
16-byte, reverse-each-byte GHASH input loops. -/
namespace Cryptopals.GCMLengthExtension

def byteWord (byte : UInt8) : BitVec 8 := BitVec.ofNat 8 byte.toNat

/-- Python: reverse block bytes, reverse bits in each byte, then read big-endian. -/
def pythonBlockToField (block : List UInt8) : BitVec 128 :=
  block.reverse.foldl (fun value byte =>
    (value <<< 8) ||| ((byteWord byte).reverse).zeroExtend 128) 0

/-- C#: scan the block backward, using the eight-step `ReverseByte` loop. -/
def csharpBlockToField (block : List UInt8) : BitVec 128 :=
  block.reverse.foldl (fun value byte =>
    (value <<< 8) |||
      (GF128Bytes.reverseByteLoop (byteWord byte)).zeroExtend 128) 0

theorem source_byte_encoders_agree (block : List UInt8) :
    csharpBlockToField block = pythonBlockToField block := by
  simp [csharpBlockToField, pythonBlockToField,
    GF128Bytes.reverseByteLoop_eq_reverse]

def officialOldLengthBytes : List UInt8 :=
  List.replicate 13 0 ++ [255, 255, 192]

def officialNewLengthBytes : List UInt8 :=
  List.replicate 12 0 ++ [1, 0, 0, 0]

theorem official_length_byte_shapes :
    officialOldLengthBytes.length = 16 ∧
    officialNewLengthBytes.length = 16 := by decide

theorem official_old_byte_encoding :
    pythonBlockToField officialOldLengthBytes =
      GF128Bit.blockToField (lengthWord 0 (16 * 2 ^ 17 - 8)) := by
  decide +kernel

theorem official_new_byte_encoding :
    pythonBlockToField officialNewLengthBytes =
      GF128Bit.blockToField (lengthWord 0 (16 * 2 ^ 17)) := by
  decide +kernel

/-- Exact source-shaped byte blocks and both literal length-byte sequences
produce the proved Challenge 65 GHASH delta for every aligned ciphertext. -/
theorem official_python_byte_length_difference
    (h : BitVec 128) (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    GCMNonceReuse.ghashWords h
      ((paddedChunks16 (full.length + 1) (full.flatten ++ half)).map
        pythonBlockToField ++ [pythonBlockToField officialOldLengthBytes]) ^^^
      GCMNonceReuse.ghashWords h
        ((paddedChunks16 (full.length + 1)
          (full.flatten ++ half ++ List.replicate 8 0)).map
          pythonBlockToField ++ [pythonBlockToField officialNewLengthBytes]) =
        GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0) h := by
  rw [official_old_byte_encoding, official_new_byte_encoding]
  exact official_chunked_length_difference pythonBlockToField h full half
    halfLength fullLength

theorem official_csharp_byte_length_difference
    (h : BitVec 128) (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    GCMNonceReuse.ghashWords h
      ((paddedChunks16 (full.length + 1) (full.flatten ++ half)).map
        csharpBlockToField ++ [csharpBlockToField officialOldLengthBytes]) ^^^
      GCMNonceReuse.ghashWords h
        ((paddedChunks16 (full.length + 1)
          (full.flatten ++ half ++ List.replicate 8 0)).map
          csharpBlockToField ++ [csharpBlockToField officialNewLengthBytes]) =
        GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0) h := by
  have same : csharpBlockToField = pythonBlockToField :=
    funext source_byte_encoders_agree
  rw [same]
  exact official_python_byte_length_difference h full half halfLength fullLength

end Cryptopals.GCMLengthExtension
