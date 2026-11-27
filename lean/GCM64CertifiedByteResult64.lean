import GCM64CertifiedWindowController64
import GCM64ByteArrayFieldJoin64
import GCM64MemoizedRecovery64
import PackedAffineUnique65

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000
set_option exponentiation.threshold 4096

/-! Compose any certified source-shaped window selector with the exact packed
observation and byte-array packet tag law. The selector certificate, not a
particular row ordering, is the mathematical interface. -/
namespace Cryptopals.GCM64CertifiedByteResult64

open GF128Rabin GCM64SmallCandidateRank GCM64PacketProjection64
open GCM64SparsePacketPolynomial64 GCM64GHASHListPolynomial64
open GCM64CertifiedWindowController64 GCM64ByteArrayFieldJoin64
open GCM64ByteEditLayout64 GCM64PackedEdit GCM64CandidateEffect
open GCM64PackedBoolean64 Cryptopals.TruncatedGCM

def editWords (edit : Nat) : Fin 17 → GF128Bit.Word :=
  GCM64CandidateEffect.editsOfList
    (GCM64CandidateEffect.selectedBitsFromTweak edit)

theorem edit_words_nonzero (edit : Nat) (bounded : edit < 2 ^ 2176)
    (nonzero : edit ≠ 0) : ∃ group : Fin 17, editWords edit group ≠ 0 := by
  by_contra noGroup
  have allZero : editWords edit = fun _ => 0 := by
    funext group
    by_contra different
    exact noGroup ⟨group, different⟩
  have packed : packEdits (editWords edit) = edit := by
    simpa only [editWords, PackedAffineUnique65.decode] using
      PackedAffineUnique65.decoded_exact_integer edit bounded
  have zeroPacked : packEdits (fun _ => 0) = 0 := by
    change GCMLengthExtension.packBooleanRow (fun _ : Fin 2176 => false) = 0
    exact GCMLengthExtension.packBooleanRow_false 2176
  rw [allZero, zeroPacked] at packed
  exact nonzero packed.symm

theorem source_delta_at_group (edits : Fin 17 → GF128Bit.Word)
    (group : Fin 17) :
    let block : Fin (messageBlocks + 1) :=
      ⟨sourceBlockIndex group, by
        have := source_block_index_valid group
        omega⟩
    pythonSourceDelta edits block = wordToField (edits group) ∧
      csharpSourceDelta edits block = wordToField (edits group) := by
  dsimp
  let block : Fin (messageBlocks + 1) :=
    ⟨sourceBlockIndex group, by
      have := source_block_index_valid group
      omega⟩
  have only (other : Fin 17) :
      block.val = editableBlockIndex other ↔ other = group := by
    change sourceBlockIndex group = sourceBlockIndex other ↔ other = group
    constructor
    · intro same
      exact (source_block_index_injective same).symm
    · intro same
      rw [same]
  have sparse : sparseDelta
      (fun power => wordToField (edits power)) block =
        wordToField (edits group) := by
    unfold sparseDelta
    simp [only]
  exact ⟨(source_deltas_eq_sparse edits block).1.trans sparse,
    (source_deltas_eq_sparse edits block).2.trans sparse⟩

theorem source_byte_packet_nonreplay (edit : Nat)
    (bounded : edit < 2 ^ 2176) (nonzero : edit ≠ 0)
    (baseline : Fin (messageBlocks + 1) → Fin 16 → ByteBlock128.Byte) :
    ∃ block : Fin (messageBlocks + 1),
      sourceByteMutation pythonEncodedEdit (editWords edit)
        block (baseline block) ≠ baseline block ∧
      sourceByteMutation csharpEncodedEdit (editWords edit)
        block (baseline block) ≠ baseline block := by
  obtain ⟨group, groupNonzero⟩ := edit_words_nonzero edit bounded nonzero
  let block : Fin (messageBlocks + 1) :=
    ⟨sourceBlockIndex group, by
      have := source_block_index_valid group
      omega⟩
  have target := source_delta_at_group (editWords edit) group
  have fieldNonzero : wordToField (editWords edit group) ≠ 0 := by
    intro zero
    exact groupNonzero ((wordToField_eq_zero_iff _).mp zero)
  refine ⟨block, ?_, ?_⟩
  · intro unchanged
    have equation := python_byte_mutation_field (editWords edit) block
      (baseline block)
    rw [unchanged, target.1] at equation
    have zero : wordToField (editWords edit group) = 0 :=
      add_left_cancel (show decodedField (baseline block) +
        wordToField (editWords edit group) = decodedField (baseline block) + 0 by
          simpa using equation.symm)
    exact fieldNonzero zero
  · intro unchanged
    have equation := csharp_byte_mutation_field (editWords edit) block
      (baseline block)
    rw [unchanged, target.2] at equation
    have zero : wordToField (editWords edit group) = 0 :=
      add_left_cancel (show decodedField (baseline block) +
        wordToField (editWords edit group) = decodedField (baseline block) + 0 by
          simpa using equation.symm)
    exact fieldNonzero zero

theorem invisible_sparse_edit (actual : GF128Bit.Word) (edit : Nat)
    (zero : GCM64RankRefinement.keyEffect edit (wordToField actual) = 0) :
    firstThirtyTwoCoordinates
      (ghash (wordToField actual)
        (List.ofFn (sparseDelta
          (fun power => wordToField (editWords edit power))))) = 0 := by
  rw [sparse_ghash_eq_packet_polynomial]
  rw [← source_word_map_eq_packet_polynomial]
  funext output
  have cell := congrFun zero output
  rw [GCM64RankRefinement.key_effect_word] at cell
  change firstThirtyTwoCoordinates
    (wordToField (GCMLengthExtension.sourceWordMap (editWords edit) actual)) output = 0 at cell
  exact cell

theorem certified_byte_result (choose : CertifiedChooser)
    (actual : GF128Bit.Word) (mask : GCMField)
    (baseline : Fin (messageBlocks + 1) → Fin 16 → ByteBlock128.Byte) :
    let outcome := recover choose (packedObservation actual)
    let edits := editWords outcome.lastEdit
    outcome.report.answer = some actual ∧
      outcome.report.queries ≤ 16646018 ∧
      outcome.report.rounds ≤ 127 ∧
      outcome.lastEdit ≠ 0 ∧ outcome.lastEdit < 2 ^ 2176 ∧
      (∃ block : Fin (messageBlocks + 1),
        sourceByteMutation GCM64ByteEditLayout64.pythonEncodedEdit edits
          block (baseline block) ≠ baseline block ∧
        sourceByteMutation GCM64ByteEditLayout64.csharpEncodedEdit edits
          block (baseline block) ≠ baseline block) ∧
      firstThirtyTwoCoordinates
        (mask + ghash (wordToField actual)
          (List.ofFn (fun block => decodedField
            (sourceByteMutation GCM64ByteEditLayout64.pythonEncodedEdit edits
              block (baseline block))))) =
          firstThirtyTwoCoordinates
            (mask + ghash (wordToField actual)
              (List.ofFn (fun block => decodedField (baseline block)))) ∧
      firstThirtyTwoCoordinates
        (mask + ghash (wordToField actual)
          (List.ofFn (fun block => decodedField
            (sourceByteMutation GCM64ByteEditLayout64.csharpEncodedEdit edits
              block (baseline block))))) =
          firstThirtyTwoCoordinates
            (mask + ghash (wordToField actual)
              (List.ofFn (fun block => decodedField (baseline block)))) := by
  dsimp
  have correct := packed_correct actual
  have answer := recover_correct choose actual (packedObservation actual) correct
  have resources := recover_resources choose (packedObservation actual)
  have edit := recover_valid_edit choose actual (packedObservation actual) correct
  obtain ⟨nonzero, bounded, accepted⟩ := edit
  have zero : GCM64RankRefinement.keyEffect
      (recover choose (packedObservation actual)).lastEdit (wordToField actual) = 0 :=
    (correct _ nonzero).mp accepted
  have tags := byte_packet_tag_of_invisible actual
    (editWords (recover choose (packedObservation actual)).lastEdit)
    mask baseline
    (invisible_sparse_edit actual _ zero)
  have nonReplay := source_byte_packet_nonreplay _ bounded nonzero baseline
  exact ⟨answer, resources.1, resources.2, nonzero, bounded,
    nonReplay, tags.1, tags.2⟩

theorem certified_bad_event_empty (choose : CertifiedChooser) :
    {actual : GF128Bit.Word |
      (recover choose (packedObservation actual)).report.answer ≠ some actual ∨
        ¬GCM64RetainedEdit.Valid (packedObservation actual)
          (recover choose (packedObservation actual)).lastEdit} = ∅ :=
  recover_bad_event_empty choose packedObservation packed_correct

def checkedSelector : CertifiedChooser :=
  fun rows active => GCM64OptimizedSelection.select rows active
    (GCM64OptimizedController.preference rows active)

theorem checked_selector_byte_result (actual : GF128Bit.Word) (mask : GCMField)
    (baseline : Fin (messageBlocks + 1) → Fin 16 → ByteBlock128.Byte) :
    let outcome := recover checkedSelector (packedObservation actual)
    let edits := editWords outcome.lastEdit
    outcome.report.answer = some actual ∧
      outcome.report.queries ≤ 16646018 ∧
      outcome.report.rounds ≤ 127 ∧
      outcome.lastEdit ≠ 0 ∧ outcome.lastEdit < 2 ^ 2176 ∧
      (∃ block : Fin (messageBlocks + 1),
        sourceByteMutation GCM64ByteEditLayout64.pythonEncodedEdit edits
          block (baseline block) ≠ baseline block ∧
        sourceByteMutation GCM64ByteEditLayout64.csharpEncodedEdit edits
          block (baseline block) ≠ baseline block) ∧
      firstThirtyTwoCoordinates
        (mask + ghash (wordToField actual)
          (List.ofFn (fun block => decodedField
            (sourceByteMutation GCM64ByteEditLayout64.pythonEncodedEdit edits
              block (baseline block))))) =
          firstThirtyTwoCoordinates
            (mask + ghash (wordToField actual)
              (List.ofFn (fun block => decodedField (baseline block)))) ∧
      firstThirtyTwoCoordinates
        (mask + ghash (wordToField actual)
          (List.ofFn (fun block => decodedField
            (sourceByteMutation GCM64ByteEditLayout64.csharpEncodedEdit edits
              block (baseline block))))) =
          firstThirtyTwoCoordinates
            (mask + ghash (wordToField actual)
              (List.ofFn (fun block => decodedField (baseline block)))) :=
  certified_byte_result checkedSelector actual mask baseline

theorem checked_selector_bad_event_empty :
    {actual : GF128Bit.Word |
      (recover checkedSelector (packedObservation actual)).report.answer ≠ some actual ∨
        ¬GCM64RetainedEdit.Valid (packedObservation actual)
          (recover checkedSelector (packedObservation actual)).lastEdit} = ∅ :=
  certified_bad_event_empty checkedSelector

end Cryptopals.GCM64CertifiedByteResult64
