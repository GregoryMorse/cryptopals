import GCM65SignatureRankWork65
import GCM65ExplicitSpanWork65
import GCM65FallbackSignatureVisits65

set_option autoImplicit false

/-! Instantiate the signature-rank solver charge with the two exact source
prefixes. The candidate-count premises are supplied by the active controller
in the surrounding recovery theorem. -/
namespace Cryptopals.GCM65SignatureRankSourceJoin65

open Cryptopals.GCM65SignatureRankWork65
open Cryptopals.GCM65ExplicitSpanWork65
open Cryptopals.GCM65FallbackSignatureVisits65

theorem source_rank_shape (candidateCount : Nat) (attempt : Fin 2)
    (positive : 0 < candidateCount) (atMost : candidateCount ≤ 128) :
    sourceAttemptWidth candidateCount attempt ≤ 17 ∧
      residualRowCount candidateCount attempt ≤ 2048 :=
  ⟨(source_attempt_width_bounds candidateCount positive atMost attempt).2,
    residual_row_count_le_2048 candidateCount positive atMost attempt⟩

theorem csharp_source_signature_rank_cap {rounds : Nat}
    (candidateCounts : Fin rounds → Nat)
    (matrix : (round : Fin rounds) → (attempt : Fin 2) →
      Fin (sourceAttemptWidth (candidateCounts round) attempt) → Nat)
    (roundBound : rounds ≤ 127)
    (positive : ∀ round, 0 < candidateCounts round)
    (atMost : ∀ round, candidateCounts round ≤ 128) :
    csharpTotal
      (fun round attempt => sourceAttemptWidth (candidateCounts round) attempt)
      (fun round attempt => residualRowCount (candidateCounts round) attempt)
      matrix ≤ 11111818754220 := by
  apply csharp_total_cap _ _ _ roundBound
  · intro round attempt
    exact (source_rank_shape _ attempt (positive round) (atMost round)).1
  · intro round attempt
    exact (source_rank_shape _ attempt (positive round) (atMost round)).2

end Cryptopals.GCM65SignatureRankSourceJoin65
