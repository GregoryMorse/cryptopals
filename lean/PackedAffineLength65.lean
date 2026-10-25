import PackedAffineUnique65

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Mathematical handoff from the exact old/new byte-length loops to the
computed unique affine edit. Both source byte-reversal routes are exact.
No packet, oracle, authentication decision or sampling law is asserted. -/
namespace Cryptopals.PackedAffineLength65

open Cryptopals.GCMLengthExtension
open Cryptopals.GCM64PackedEdit
open Cryptopals.PackedAffineUnique65

def lengthTarget (output : Fin 17) (input : Fin 128) : ZMod 2 :=
  lowCoordinate output (GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0) (inputBitWord input))

def byteDifference (encode : List UInt8 → BitVec 128) (h : BitVec 128)
    (full : List (List UInt8)) (half oldLength newLength : List UInt8) : BitVec 128 :=
  Cryptopals.GCMNonceReuse.ghashWords h
    ((paddedChunks16 (full.length + 1) (full.flatten ++ half)).map encode ++ [encode oldLength]) ^^^
  Cryptopals.GCMNonceReuse.ghashWords h
    ((paddedChunks16 (full.length + 1) (full.flatten ++ half ++ List.replicate 8 0)).map encode ++
      [encode newLength])

theorem python_length_target (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8) (fullLength : ∀ block ∈ full, block.length = 16)
    (output : Fin 17) (input : Fin 128) :
    lowCoordinate output (byteDifference pythonBlockToField (inputBitWord input) full half
      officialOldLengthBytes officialNewLengthBytes) = lengthTarget output input := by
  unfold byteDifference
  rw [official_python_byte_length_difference _ full half halfLength fullLength]
  rfl

theorem csharp_length_target (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8) (fullLength : ∀ block ∈ full, block.length = 16)
    (output : Fin 17) (input : Fin 128) :
    lowCoordinate output (byteDifference csharpBlockToField (inputBitWord input) full half
      officialOldLengthBytes officialNewLengthBytes) = lengthTarget output input := by
  unfold byteDifference
  rw [official_csharp_byte_length_difference _ full half halfLength fullLength]
  rfl

def pythonEditBlock (value : Nat) (power : Fin 17) : GF128Bit.Word :=
  Cryptopals.GF128Bytes.reverseByBytes (decode value power)

def csharpEditBlock (value : Nat) (power : Fin 17) : GF128Bit.Word :=
  Cryptopals.GF128Bytes.reverseByCSharpByteLoop (decode value power)

theorem source_edit_blocks_agree (value : Nat) (power : Fin 17) :
    pythonEditBlock value power = csharpEditBlock value power := by
  exact (Cryptopals.GF128Bytes.reverseByBytes_eq_blockToField _).trans
    (Cryptopals.GF128Bytes.reverseByCSharpByteLoop_eq_blockToField _).symm

theorem edit_blocks_roundtrip (value : Nat) (power : Fin 17) :
    GF128Bit.blockToField (pythonEditBlock value power) = decode value power ∧
      GF128Bit.blockToField (csharpEditBlock value power) = decode value power := by
  have python : GF128Bit.blockToField (pythonEditBlock value power) = decode value power := by
    rw [pythonEditBlock, Cryptopals.GF128Bytes.reverseByBytes_eq_fieldToBlock,
      GF128Bit.blockToField_fieldToBlock]
  exact ⟨python, by rw [← source_edit_blocks_agree]; exact python⟩

theorem computed_length_equations (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8) (fullLength : ∀ block ∈ full, block.length = 16) :
    ∃ value, Cryptopals.PackedAffineSolver.solve 2176 matrix (values lengthTarget) = some value ∧
      packEdits (decode value) = value ∧
      (∀ output : Fin 17, ∀ input : Fin 128,
        packedRowMap (decode value) output input = lowCoordinate output
          (byteDifference pythonBlockToField (inputBitWord input) full half
            officialOldLengthBytes officialNewLengthBytes)) ∧
      (∀ output : Fin 17, ∀ input : Fin 128,
        packedRowMap (decode value) output input = lowCoordinate output
          (byteDifference csharpBlockToField (inputBitWord input) full half
            officialOldLengthBytes officialNewLengthBytes)) ∧
      (∀ power : Fin 17, GF128Bit.blockToField (pythonEditBlock value power) = decode value power ∧
        GF128Bit.blockToField (csharpEditBlock value power) = decode value power) ∧
      (∀ edits : Fin 17 → GF128Bit.Word, packedRowMap edits = lengthTarget → edits = decode value) := by
  obtain ⟨value, accepted, packed, matching, unique⟩ := computed_edits_unique lengthTarget
  refine ⟨value, accepted, packed, ?_, ?_, edit_blocks_roundtrip value, unique⟩
  · intro output input
    rw [python_length_target full half halfLength fullLength, matching]
  · intro output input
    rw [csharp_length_target full half halfLength fullLength, matching]

end Cryptopals.PackedAffineLength65
