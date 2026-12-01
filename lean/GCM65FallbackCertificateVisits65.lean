import GCM65ExplicitSpanWork65
import GCM65FallbackSignatureVisits65

set_option autoImplicit false

/-! Source-loop counts for the progress-window certificate. The forced-row
dot loop and the recomputed residual-row dot loop together visit all 32 tag
rows per candidate and selected tweak. The map loop charges its 128-bit XORs.
Packing, rank checks, and integer-runtime operations are separate. -/
namespace Cryptopals.GCM65FallbackCertificateVisits65

open Cryptopals.GCM65ExplicitSpanWork65
open Cryptopals.GCM65FallbackSignatureVisits65
open Cryptopals.GCM65FallbackDependencyRankJoin65
open Cryptopals.GCM64OptimizedController

def certificateBigDots (candidateCount : Nat) (attempt : Fin 2) : Nat :=
  sourceAttemptWidth candidateCount attempt *
    (attemptForced candidateCount attempt * candidateCount +
      residualRowCount candidateCount attempt)

def certificateFieldDots (candidateCount : Nat) (attempt : Fin 2) : Nat :=
  sourceAttemptWidth candidateCount attempt *
    residualRowCount candidateCount attempt

def certificateMapXorBits (candidateCount : Nat) (attempt : Fin 2) : Nat :=
  sourceAttemptWidth candidateCount attempt * (2176 * 128 * 128)

theorem certificate_attempt_caps (candidateCount : Nat) (attempt : Fin 2)
    (positive : 0 < candidateCount) (atMost : candidateCount ≤ 128) :
    certificateBigDots candidateCount attempt ≤ 69632 ∧
    certificateFieldDots candidateCount attempt ≤ 34816 ∧
    certificateMapXorBits candidateCount attempt ≤ 606076928 := by
  have forcedBound := attempt_forced_bounds candidateCount positive atMost attempt
  have widthBound := source_attempt_width_bounds candidateCount positive atMost attempt
  have rowBound := residual_row_count_le_2048 candidateCount positive atMost attempt
  have split :
      attemptForced candidateCount attempt +
        (32 - attemptForced candidateCount attempt) = 32 := by omega
  have totalRows :
      attemptForced candidateCount attempt * candidateCount +
        residualRowCount candidateCount attempt = 32 * candidateCount := by
    unfold residualRowCount
    calc
      attemptForced candidateCount attempt * candidateCount +
          (32 - attemptForced candidateCount attempt) * candidateCount =
            (attemptForced candidateCount attempt +
              (32 - attemptForced candidateCount attempt)) * candidateCount := by ring
      _ = 32 * candidateCount := by rw [split]
  constructor
  · unfold certificateBigDots
    rw [totalRows]
    calc
      sourceAttemptWidth candidateCount attempt * (32 * candidateCount)
          ≤ 17 * (32 * 128) :=
            Nat.mul_le_mul widthBound.2 (Nat.mul_le_mul_left 32 atMost)
      _ = 69632 := by decide
  constructor
  · unfold certificateFieldDots
    calc
      sourceAttemptWidth candidateCount attempt *
          residualRowCount candidateCount attempt ≤ 17 * 2048 :=
            Nat.mul_le_mul widthBound.2 rowBound
      _ = 34816 := by decide
  · unfold certificateMapXorBits
    calc
      sourceAttemptWidth candidateCount attempt * (2176 * 128 * 128)
          ≤ 17 * (2176 * 128 * 128) :=
            Nat.mul_le_mul_right _ widthBound.2
      _ = 606076928 := by decide

def allCertificateBigDots (rounds : Nat)
    (candidateCounts : Fin rounds → Nat) : Nat :=
  ∑ round : Fin rounds, ∑ attempt : Fin 2,
    certificateBigDots (candidateCounts round) attempt

def allCertificateFieldDots (rounds : Nat)
    (candidateCounts : Fin rounds → Nat) : Nat :=
  ∑ round : Fin rounds, ∑ attempt : Fin 2,
    certificateFieldDots (candidateCounts round) attempt

def allCertificateMapXorBits (rounds : Nat)
    (candidateCounts : Fin rounds → Nat) : Nat :=
  ∑ round : Fin rounds, ∑ attempt : Fin 2,
    certificateMapXorBits (candidateCounts round) attempt

theorem certificate_recovery_caps (observe : Nat → Bool)
    (knowledgeRows : Fin (recover observe).rounds → Nat)
    (knowledgeMatrix knowledgeValues :
      (round : Fin (recover observe).rounds) →
      Fin (knowledgeRows round) → Nat)
    (activeRank : ∀ round,
      (Cryptopals.PackedAffineController.result 128
        (knowledgeMatrix round) (knowledgeValues round)).rank < 127) :
    let counts := solverCandidateCounts (recover observe).rounds
      knowledgeRows knowledgeMatrix knowledgeValues
    allCertificateBigDots (recover observe).rounds counts ≤ 17686528 ∧
      allCertificateFieldDots (recover observe).rounds counts ≤ 8843264 ∧
      allCertificateMapXorBits (recover observe).rounds counts ≤
        153943539712 := by
  dsimp only
  have candidatePositive (round : Fin (recover observe).rounds) :
      0 < solverCandidateCounts (recover observe).rounds
        knowledgeRows knowledgeMatrix knowledgeValues round := by
    have two := active_solver_candidate_count_ge_two
      ((recover observe).rounds) knowledgeRows knowledgeMatrix
      knowledgeValues round (activeRank round)
    omega
  have candidateBound (round : Fin (recover observe).rounds) :=
    solver_candidate_count_le_128 _ knowledgeRows knowledgeMatrix
      knowledgeValues round
  have roundsBound := recover_round_cap observe
  constructor
  · unfold allCertificateBigDots
    calc
      (∑ round : Fin (recover observe).rounds, ∑ attempt : Fin 2,
          certificateBigDots
            (solverCandidateCounts (recover observe).rounds knowledgeRows
              knowledgeMatrix knowledgeValues round) attempt)
          ≤ ∑ _round : Fin (recover observe).rounds,
              ∑ _attempt : Fin 2, 69632 := by
                apply Finset.sum_le_sum
                intro round _
                apply Finset.sum_le_sum
                intro attempt _
                exact (certificate_attempt_caps _ attempt
                  (candidatePositive round) (candidateBound round)).1
      _ = (recover observe).rounds * (2 * 69632) := by simp
      _ ≤ 17686528 := by omega
  constructor
  · unfold allCertificateFieldDots
    calc
      (∑ round : Fin (recover observe).rounds, ∑ attempt : Fin 2,
          certificateFieldDots
            (solverCandidateCounts (recover observe).rounds knowledgeRows
              knowledgeMatrix knowledgeValues round) attempt)
          ≤ ∑ _round : Fin (recover observe).rounds,
              ∑ _attempt : Fin 2, 34816 := by
                apply Finset.sum_le_sum
                intro round _
                apply Finset.sum_le_sum
                intro attempt _
                exact (certificate_attempt_caps _ attempt
                  (candidatePositive round) (candidateBound round)).2.1
      _ = (recover observe).rounds * (2 * 34816) := by simp
      _ ≤ 8843264 := by omega
  · unfold allCertificateMapXorBits
    calc
      (∑ round : Fin (recover observe).rounds, ∑ attempt : Fin 2,
          certificateMapXorBits
            (solverCandidateCounts (recover observe).rounds knowledgeRows
              knowledgeMatrix knowledgeValues round) attempt)
          ≤ ∑ _round : Fin (recover observe).rounds,
              ∑ _attempt : Fin 2, 606076928 := by
                apply Finset.sum_le_sum
                intro round _
                apply Finset.sum_le_sum
                intro attempt _
                exact (certificate_attempt_caps _ attempt
                  (candidatePositive round) (candidateBound round)).2.2
      _ = (recover observe).rounds * (2 * 606076928) := by simp
      _ ≤ 153943539712 := by omega

end Cryptopals.GCM65FallbackCertificateVisits65
