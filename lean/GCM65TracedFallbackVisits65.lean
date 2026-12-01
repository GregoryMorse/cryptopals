import GCM64RecoveryTrace
import GCM64PackedCandidateCountBridge
import GCM65ExplicitSpanWork65
import GCM65FallbackSignatureVisits65

set_option autoImplicit false

/-! Apply source-shaped fallback visit bounds to the active inputs actually
recorded by the finite recovery controller. This removes the arbitrary
per-round active-rank premise for these controller-level counts. -/
namespace Cryptopals.GCM65TracedFallbackVisits65

open Cryptopals.GCM64OptimizedController
open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM65ExplicitSpanWork65
open Cryptopals.GCM65FallbackSolveControllerJoin65
open Cryptopals.GCM65FallbackSignatureVisits65
open Cryptopals.GCM64PackedCandidateCountBridge

def tracedCandidateCount (observe : Nat → Bool)
    (round : Fin (recoveryInputs observe).length) : Nat :=
  count ((recoveryInputs observe).get round)

theorem traced_candidate_count_bounds (observe : Nat → Bool)
    (round : Fin (recoveryInputs observe).length) :
    0 < tracedCandidateCount observe round ∧
      tracedCandidateCount observe round ≤ 128 := by
  have bounds := recoveryInput_count_bounds observe round
  unfold tracedCandidateCount
  omega

theorem traced_candidate_count_eq_packed_basis_length (observe : Nat → Bool)
    (round : Fin (recoveryInputs observe).length) :
    tracedCandidateCount observe round =
      (Cryptopals.PackedAffineComplete.basisList 128
        ((recoveryInputs observe).get round).get (fun _ => 0)).length := by
  unfold tracedCandidateCount
  exact candidate_count_eq_packed_basis_length _

theorem traced_span_xor_bit_work_le (observe : Nat → Bool)
    (signatures : Fin (recoveryInputs observe).length → Fin 2 → List Nat) :
    spanXorBitWork (recoveryInputs observe).length
      (fun round attempt =>
        expandedValues
          (sourceAttemptWidth (tracedCandidateCount observe round) attempt)
          (signatures round attempt) ({0} : Finset Nat) 0) ≤
      34090782720 := by
  apply source_span_xor_bit_work_le _ _ _
    (recoveryInputs_length_le_127 observe)
  · intro round attempt
    have bounds := traced_candidate_count_bounds observe round
    exact (source_attempt_width_bounds _ bounds.1 bounds.2 attempt).1
  · intro round attempt
    have bounds := traced_candidate_count_bounds observe round
    exact (source_attempt_width_bounds _ bounds.1 bounds.2 attempt).2

theorem traced_signature_bit_tests_le (observe : Nat → Bool)
    (rowCounts : Fin (recoveryInputs observe).length → Fin 2 → Nat)
    (matrix values :
      (round : Fin (recoveryInputs observe).length) →
      (attempt : Fin 2) → Fin (rowCounts round attempt) → Nat) :
    allSignatureBitTests (recoveryInputs observe).length
      (tracedCandidateCount observe) rowCounts matrix values ≤
      2463096635392 := by
  exact all_signature_bit_tests_le _ _ _ _ _
    (recoveryInputs_length_le_127 observe)
    (fun round => (traced_candidate_count_bounds observe round).1)
    (fun round => (traced_candidate_count_bounds observe round).2)

end Cryptopals.GCM65TracedFallbackVisits65
