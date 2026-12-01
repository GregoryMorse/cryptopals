import GCM64ParametricRecoveryTrace
import GCM64PackedCandidateCountBridge
import GCM65FallbackCertificateVisits65

set_option autoImplicit false

/-! Apply the fallback span, signature, and certificate visit caps to every
certified-window recovery policy, not only the deterministic Lean selector. -/
namespace Cryptopals.GCM65ParametricFallbackVisits65

open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM64PackedCandidateCountBridge
open Cryptopals.GCM64ParametricRecovery
open Cryptopals.GCM64ParametricRecoveryTrace
open Cryptopals.GCM65ExplicitSpanWork65
open Cryptopals.GCM65FallbackSignatureVisits65
open Cryptopals.GCM65FallbackCertificateVisits65
open Cryptopals.PackedAffineComplete

def candidateCount (choose : WindowChoice) (observe : Nat → Bool)
    (round : Fin (recoveryInputsWith choose observe).length) : Nat :=
  count ((recoveryInputsWith choose observe).get round)

theorem candidate_count_bounds (choose : WindowChoice)
    (observe : Nat → Bool)
    (round : Fin (recoveryInputsWith choose observe).length) :
    0 < candidateCount choose observe round ∧
      candidateCount choose observe round ≤ 128 := by
  have bounds := recoveryInputWith_count_bounds choose observe round
  unfold candidateCount
  omega

theorem candidate_count_eq_packed_basis_length (choose : WindowChoice)
    (observe : Nat → Bool)
    (round : Fin (recoveryInputsWith choose observe).length) :
    candidateCount choose observe round =
      (basisList 128 ((recoveryInputsWith choose observe).get round).get
        (fun _ => 0)).length := by
  unfold candidateCount
  exact Cryptopals.GCM64PackedCandidateCountBridge.candidate_count_eq_packed_basis_length _

theorem span_xor_bit_work_le (choose : WindowChoice)
    (observe : Nat → Bool)
    (signatures : Fin (recoveryInputsWith choose observe).length →
      Fin 2 → List Nat) :
    spanXorBitWork (recoveryInputsWith choose observe).length
      (fun round attempt =>
        expandedValues
          (sourceAttemptWidth (candidateCount choose observe round) attempt)
          (signatures round attempt) ({0} : Finset Nat) 0) ≤
      34090782720 := by
  apply source_span_xor_bit_work_le _ _ _
    (recoveryInputsWith_length_le_127 choose observe)
  · intro round attempt
    have bounds := candidate_count_bounds choose observe round
    exact (source_attempt_width_bounds _ bounds.1 bounds.2 attempt).1
  · intro round attempt
    have bounds := candidate_count_bounds choose observe round
    exact (source_attempt_width_bounds _ bounds.1 bounds.2 attempt).2

theorem signature_bit_tests_le (choose : WindowChoice)
    (observe : Nat → Bool)
    (rowCounts : Fin (recoveryInputsWith choose observe).length → Fin 2 → Nat)
    (matrix values :
      (round : Fin (recoveryInputsWith choose observe).length) →
      (attempt : Fin 2) → Fin (rowCounts round attempt) → Nat) :
    allSignatureBitTests (recoveryInputsWith choose observe).length
      (candidateCount choose observe) rowCounts matrix values ≤
      2463096635392 := by
  exact all_signature_bit_tests_le _ _ _ _ _
    (recoveryInputsWith_length_le_127 choose observe)
    (fun round => (candidate_count_bounds choose observe round).1)
    (fun round => (candidate_count_bounds choose observe round).2)

private theorem sum_attempt_le (rounds cap : Nat)
    (work : Fin rounds → Fin 2 → Nat)
    (each : ∀ round attempt, work round attempt ≤ cap) :
    (∑ round : Fin rounds, ∑ attempt : Fin 2, work round attempt) ≤
      rounds * (2 * cap) := by
  calc
    (∑ round : Fin rounds, ∑ attempt : Fin 2, work round attempt)
        ≤ ∑ _round : Fin rounds, ∑ _attempt : Fin 2, cap := by
          apply Finset.sum_le_sum
          intro round _
          apply Finset.sum_le_sum
          intro attempt _
          exact each round attempt
    _ = rounds * (2 * cap) := by simp

theorem certificate_visit_caps (choose : WindowChoice)
    (observe : Nat → Bool) :
    let counts := candidateCount choose observe
    let rounds := (recoveryInputsWith choose observe).length
    allCertificateBigDots rounds counts ≤ 17686528 ∧
      allCertificateFieldDots rounds counts ≤ 8843264 ∧
      allCertificateMapXorBits rounds counts ≤ 153943539712 := by
  dsimp only
  have roundsBound := recoveryInputsWith_length_le_127 choose observe
  have caps (round : Fin (recoveryInputsWith choose observe).length)
      (attempt : Fin 2) :=
    certificate_attempt_caps (candidateCount choose observe round) attempt
      (candidate_count_bounds choose observe round).1
      (candidate_count_bounds choose observe round).2
  constructor
  · unfold allCertificateBigDots
    have sumBound := sum_attempt_le _ 69632
      (fun round attempt =>
        certificateBigDots (candidateCount choose observe round) attempt)
      (fun round attempt => (caps round attempt).1)
    omega
  constructor
  · unfold allCertificateFieldDots
    have sumBound := sum_attempt_le _ 34816
      (fun round attempt =>
        certificateFieldDots (candidateCount choose observe round) attempt)
      (fun round attempt => (caps round attempt).2.1)
    omega
  · unfold allCertificateMapXorBits
    have sumBound := sum_attempt_le _ 606076928
      (fun round attempt =>
        certificateMapXorBits (candidateCount choose observe round) attempt)
      (fun round attempt => (caps round attempt).2.2)
    omega

end Cryptopals.GCM65ParametricFallbackVisits65
