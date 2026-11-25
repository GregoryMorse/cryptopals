import GCM65CompleteComposition

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

namespace Cryptopals.GCM65AffineJoin65

open GF128Rabin GCMLengthExtension PackedAffineUnique65 PackedAffineLength65
open GCM65CompleteComposition

/-- The length difference holds for every input word on the Python byte route. -/
theorem python_all_word_length_delta (word : GF128Bit.Word)
    (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    byteDifference pythonBlockToField word full half
      officialOldLengthBytes officialNewLengthBytes =
        GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0) word := by
  exact official_python_byte_length_difference word full half halfLength fullLength

/-- The same all-word identity holds for the C# byte route. -/
theorem csharp_all_word_length_delta (word : GF128Bit.Word)
    (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    byteDifference csharpBlockToField word full half
      officialOldLengthBytes officialNewLengthBytes =
        GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0) word := by
  exact official_csharp_byte_length_difference word full half halfLength fullLength

/-- The complete solution set of the admitted affine edit system is a singleton. -/
theorem exact_edit_solution_set (edits : Fin 17 → GF128Bit.Word) :
    packedRowMap edits = lengthTarget ↔ edits = decode affineTweak := by
  constructor
  · exact affine_unique edits
  · intro equal
    rw [equal]
    exact affine_equations

/-- Every solution, not merely the solver's chosen witness, cancels the
    low seventeen coordinates for every input word. -/
theorem every_solution_cancels (edits : Fin 17 → GF128Bit.Word)
    (solves : packedRowMap edits = lengthTarget)
    (word : GF128Bit.Word) (row : Fin 17) :
    lowCoordinate row
      (sourceWordMap edits word ^^^
        GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0) word) = 0 := by
  rw [affine_unique edits solves]
  exact affine_forced_rows word row

/-- The cancellation is exact on both byte encodings, with the full and
    half-block length hypotheses exposed. -/
theorem every_solution_byte_cancels (edits : Fin 17 → GF128Bit.Word)
    (solves : packedRowMap edits = lengthTarget)
    (word : GF128Bit.Word) (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) (row : Fin 17) :
    lowCoordinate row
      (sourceWordMap edits word ^^^
        byteDifference pythonBlockToField word full half
          officialOldLengthBytes officialNewLengthBytes) = 0 ∧
    lowCoordinate row
      (sourceWordMap edits word ^^^
        byteDifference csharpBlockToField word full half
          officialOldLengthBytes officialNewLengthBytes) = 0 := by
  constructor
  · rw [python_all_word_length_delta word full half halfLength fullLength]
    exact every_solution_cancels edits solves word row
  · rw [csharp_all_word_length_delta word full half halfLength fullLength]
    exact every_solution_cancels edits solves word row

/-- Both emitted block encodings decode to every valid solution's edits. -/
theorem every_solution_edit_blocks (edits : Fin 17 → GF128Bit.Word)
    (solves : packedRowMap edits = lengthTarget) (power : Fin 17) :
    GF128Bit.blockToField (pythonEditBlock affineTweak power) = edits power ∧
      GF128Bit.blockToField (csharpEditBlock affineTweak power) = edits power := by
  rw [affine_unique edits solves]
  exact edit_blocks_roundtrip affineTweak power

end Cryptopals.GCM65AffineJoin65
