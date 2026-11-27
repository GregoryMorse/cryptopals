import GCM65AffineJoin65
import GCM65FiniteObservation65

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Full-word byte residuals for both host encodings. The affine edit need
only cancel the first seventeen coordinates; the finite controller checks
the remaining visible coordinates and then uses the proved fallback. -/
namespace Cryptopals.GCM65ByteObservationJoin65

open GF128Rabin GCMLengthExtension GCM65CompleteComposition
open PackedAffineLength65
open GCM64PackedBoolean64

def pythonByteResidual (word : GF128Bit.Word) (edit : Nat)
    (full : List (List UInt8)) (half : List UInt8) : GF128Bit.Word :=
  sourceWordMap (PackedAffineUnique65.decode edit) word ^^^
    byteDifference pythonBlockToField word full half
      officialOldLengthBytes officialNewLengthBytes

def csharpByteResidual (word : GF128Bit.Word) (edit : Nat)
    (full : List (List UInt8)) (half : List UInt8) : GF128Bit.Word :=
  sourceWordMap (PackedAffineUnique65.decode edit) word ^^^
    byteDifference csharpBlockToField word full half
      officialOldLengthBytes officialNewLengthBytes

theorem python_byte_residual_eq_affine (word : GF128Bit.Word) (edit : Nat)
    (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    pythonByteResidual word edit full half = affineResidual word edit := by
  unfold pythonByteResidual affineResidual
  rw [GCM65AffineJoin65.python_all_word_length_delta word full half halfLength fullLength]

theorem csharp_byte_residual_eq_affine (word : GF128Bit.Word) (edit : Nat)
    (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    csharpByteResidual word edit full half = affineResidual word edit := by
  unfold csharpByteResidual affineResidual
  rw [GCM65AffineJoin65.csharp_all_word_length_delta word full half halfLength fullLength]

def pythonByteObservation (word : GF128Bit.Word)
    (full : List (List UInt8)) (half : List UInt8) (edit : Nat) : Bool :=
  decide ((pythonByteResidual word edit full half).setWidth 32 = 0)

def csharpByteObservation (word : GF128Bit.Word)
    (full : List (List UInt8)) (half : List UInt8) (edit : Nat) : Bool :=
  decide ((csharpByteResidual word edit full half).setWidth 32 = 0)

theorem python_byte_observation_correct (word : GF128Bit.Word)
    (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    AffineCorrect word (pythonByteObservation word full half) := by
  intro edit _
  simp only [pythonByteObservation, decide_eq_true_eq]
  rw [python_byte_residual_eq_affine word edit full half halfLength fullLength]

theorem csharp_byte_observation_correct (word : GF128Bit.Word)
    (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    AffineCorrect word (csharpByteObservation word full half) := by
  intro edit _
  simp only [csharpByteObservation, decide_eq_true_eq]
  rw [csharp_byte_residual_eq_affine word edit full half halfLength fullLength]

theorem python_byte_two_branch_recovers (word : GF128Bit.Word)
    (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    ∃ selection,
      (solve (pythonByteObservation word full half) (packedObservation word)).answer =
        some selection ∧ Valid word (packedObservation word) selection :=
  solve_correct word (pythonByteObservation word full half) (packedObservation word)
    (packed_correct word) (python_byte_observation_correct word full half halfLength fullLength)

theorem csharp_byte_two_branch_recovers (word : GF128Bit.Word)
    (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    ∃ selection,
      (solve (csharpByteObservation word full half) (packedObservation word)).answer =
        some selection ∧ Valid word (packedObservation word) selection :=
  solve_correct word (csharpByteObservation word full half) (packedObservation word)
    (packed_correct word) (csharp_byte_observation_correct word full half halfLength fullLength)

theorem python_byte_bad_event_empty (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    {word : GF128Bit.Word |
      Bad word (pythonByteObservation word full half) (packedObservation word)} = ∅ :=
  whole_bad_event_empty (fun word => pythonByteObservation word full half)
    packedObservation (fun word => packed_correct word)
    (fun word => python_byte_observation_correct word full half halfLength fullLength)

theorem csharp_byte_bad_event_empty (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8)
    (fullLength : ∀ block ∈ full, block.length = 16) :
    {word : GF128Bit.Word |
      Bad word (csharpByteObservation word full half) (packedObservation word)} = ∅ :=
  whole_bad_event_empty (fun word => csharpByteObservation word full half)
    packedObservation (fun word => packed_correct word)
    (fun word => csharp_byte_observation_correct word full half halfLength fullLength)

theorem both_byte_query_caps (word : GF128Bit.Word)
    (full : List (List UInt8)) (half : List UInt8) :
    (solve (pythonByteObservation word full half) (packedObservation word)).queries ≤ 16646020 ∧
      (solve (csharpByteObservation word full half) (packedObservation word)).queries ≤ 16646020 :=
  ⟨solve_query_cap (pythonByteObservation word full half) (packedObservation word),
    solve_query_cap (csharpByteObservation word full half) (packedObservation word)⟩

end Cryptopals.GCM65ByteObservationJoin65
