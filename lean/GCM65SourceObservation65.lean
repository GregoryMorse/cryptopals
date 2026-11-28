import GCM65BaselineDecomposition65
import GCM65ByteObservationJoin65

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Connect the actual source-length ciphertext byte loops to the checked
affine two-branch result, without an assumed full/half-block split. -/
namespace Cryptopals.GCM65SourceObservation65

open Cryptopals.GCM65BaselineDecomposition65
open Cryptopals.GCMLengthExtension
open Cryptopals.GCM65CompleteComposition
open Cryptopals.GCM65ByteObservationJoin65
open Cryptopals.PackedAffineLength65
open Cryptopals.GCM64PackedBoolean64

def pythonSourceResidual (word : GF128Bit.Word) (edit : Nat)
    (ciphertext : List UInt8) : GF128Bit.Word :=
  sourceWordMap (PackedAffineUnique65.decode edit) word ^^^
    sourceLengthDifference pythonBlockToField word ciphertext

def csharpSourceResidual (word : GF128Bit.Word) (edit : Nat)
    (ciphertext : List UInt8) : GF128Bit.Word :=
  sourceWordMap (PackedAffineUnique65.decode edit) word ^^^
    sourceLengthDifference csharpBlockToField word ciphertext

theorem source_residuals_eq_affine (word : GF128Bit.Word) (edit : Nat)
    (ciphertext : List UInt8)
    (size : ciphertext.length = 16 * TruncatedGCM.messageBlocks - 8) :
    pythonSourceResidual word edit ciphertext = affineResidual word edit ∧
      csharpSourceResidual word edit ciphertext = affineResidual word edit := by
  obtain ⟨pythonLength, csharpLength⟩ :=
    source_byte_length_difference word ciphertext size
  constructor
  · unfold pythonSourceResidual affineResidual
    rw [pythonLength]
  · unfold csharpSourceResidual affineResidual
    rw [csharpLength]

def pythonSourceObservation (word : GF128Bit.Word)
    (ciphertext : List UInt8) (edit : Nat) : Bool :=
  decide ((pythonSourceResidual word edit ciphertext).setWidth 32 = 0)

def csharpSourceObservation (word : GF128Bit.Word)
    (ciphertext : List UInt8) (edit : Nat) : Bool :=
  decide ((csharpSourceResidual word edit ciphertext).setWidth 32 = 0)

theorem source_observations_correct (word : GF128Bit.Word)
    (ciphertext : List UInt8)
    (size : ciphertext.length = 16 * TruncatedGCM.messageBlocks - 8) :
    AffineCorrect word (pythonSourceObservation word ciphertext) ∧
      AffineCorrect word (csharpSourceObservation word ciphertext) := by
  constructor
  · intro edit _
    simp only [pythonSourceObservation, decide_eq_true_eq]
    rw [(source_residuals_eq_affine word edit ciphertext size).1]
  · intro edit _
    simp only [csharpSourceObservation, decide_eq_true_eq]
    rw [(source_residuals_eq_affine word edit ciphertext size).2]

theorem source_recovers_both (word : GF128Bit.Word)
    (ciphertext : List UInt8)
    (size : ciphertext.length = 16 * TruncatedGCM.messageBlocks - 8) :
    (∃ selection,
      (solve (pythonSourceObservation word ciphertext)
        (packedObservation word)).answer = some selection ∧
      Valid word (packedObservation word) selection) ∧
    (∃ selection,
      (solve (csharpSourceObservation word ciphertext)
        (packedObservation word)).answer = some selection ∧
      Valid word (packedObservation word) selection) := by
  obtain ⟨pythonCorrect, csharpCorrect⟩ :=
    source_observations_correct word ciphertext size
  exact ⟨
    solve_correct word (pythonSourceObservation word ciphertext)
      (packedObservation word) (packed_correct word) pythonCorrect,
    solve_correct word (csharpSourceObservation word ciphertext)
      (packedObservation word) (packed_correct word) csharpCorrect⟩

theorem source_bad_events_empty (ciphertext : List UInt8)
    (size : ciphertext.length = 16 * TruncatedGCM.messageBlocks - 8) :
    {word : GF128Bit.Word |
      Bad word (pythonSourceObservation word ciphertext) (packedObservation word)} = ∅ ∧
    {word : GF128Bit.Word |
      Bad word (csharpSourceObservation word ciphertext) (packedObservation word)} = ∅ := by
  constructor
  · exact whole_bad_event_empty (fun word => pythonSourceObservation word ciphertext)
      packedObservation (fun word => packed_correct word)
      (fun word => (source_observations_correct word ciphertext size).1)
  · exact whole_bad_event_empty (fun word => csharpSourceObservation word ciphertext)
      packedObservation (fun word => packed_correct word)
      (fun word => (source_observations_correct word ciphertext size).2)

theorem source_query_caps (word : GF128Bit.Word) (ciphertext : List UInt8) :
    (solve (pythonSourceObservation word ciphertext)
      (packedObservation word)).queries ≤ 16646020 ∧
    (solve (csharpSourceObservation word ciphertext)
      (packedObservation word)).queries ≤ 16646020 :=
  ⟨solve_query_cap (pythonSourceObservation word ciphertext) (packedObservation word),
    solve_query_cap (csharpSourceObservation word ciphertext) (packedObservation word)⟩

end Cryptopals.GCM65SourceObservation65
