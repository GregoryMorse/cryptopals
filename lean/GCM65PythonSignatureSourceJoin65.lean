import GCM65SignatureRankWork65
import GCM64SourceSignatureGeneral

set_option autoImplicit false
set_option exponentiation.threshold 4096

/-! The literal Python signature list meets the bit-width premises used by
the highest-pivot rank-work theorem. -/
namespace Cryptopals.GCM65PythonSignatureSourceJoin65

open Cryptopals.GCM65SignatureRankWork65
open Cryptopals.GCM64SourceSignatureGeneral
open Cryptopals.GCM64OptimizedSelection
open Cryptopals.GCM64PackedDependency
open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCMLengthExtension

theorem source_signature_list_bounded (rows : List Nat)
    (proposal : Proposal)
    (widthBound : remaining proposal.level * count rows ≤ 2048) :
    ∀ signature ∈ sourceSignatureList rows proposal,
      signature < 2 ^ 2048 := by
  intro value member
  change value ∈ List.ofFn (fun index : Fin proposal.entries.length =>
    sourceRowSignature rows proposal.level (proposal.entries.get index)) at member
  obtain ⟨index, same⟩ := List.mem_ofFn.mp member
  have small : sourceRowSignature rows proposal.level
      (proposal.entries.get index) <
        2 ^ (remaining proposal.level * count rows) := by
    unfold sourceRowSignature
    exact packBooleanRow_lt_two_pow _
  rw [← same]
  exact lt_of_lt_of_le small (Nat.pow_le_pow_right (by decide) widthBound)

theorem python_source_signature_rank_cap (rows : List Nat)
    (proposal : Proposal)
    (lengthBound : proposal.entries.length ≤ 17)
    (widthBound : remaining proposal.level * count rows ≤ 2048) :
    pythonSignatureBitUnits (sourceSignatureList rows proposal) ≤
      285247488 := by
  apply python_signature_rank_cap
  · simpa [sourceSignatureList] using lengthBound
  · exact source_signature_list_bounded rows proposal widthBound

end Cryptopals.GCM65PythonSignatureSourceJoin65
