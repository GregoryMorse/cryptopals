import GCM65FallbackSolveControllerJoin65
import PackedAffineComplete

set_option autoImplicit false

/-! Count the mathematical dot-product coordinates in the source fallback's
residual-signature construction. This is a fixed-width manual-dot visit
certificate, not a byte-accurate runtime charge for Python or .NET shifts. -/
namespace Cryptopals.GCM65FallbackSignatureVisits65

open Cryptopals.GCM65FallbackSolveControllerJoin65
open Cryptopals.GCM65FallbackDependencyRankJoin65
open Cryptopals.GCM64OptimizedController
open Cryptopals.PackedAffineComplete

def attemptForced (candidateCount : Nat) (attempt : Fin 2) : Nat :=
  if attempt.val = 0 then preferredForced candidateCount else 16

theorem attempt_forced_bounds (candidateCount : Nat)
    (positive : 0 < candidateCount) (atMost : candidateCount ≤ 128)
    (attempt : Fin 2) :
    16 ≤ attemptForced candidateCount attempt ∧
      attemptForced candidateCount attempt ≤ 31 := by
  have lower := preferred_forced_ge_16 candidateCount positive atMost
  have upper := preferred_forced_le_31 candidateCount
  by_cases first : attempt.val = 0
  · simp only [attemptForced, first, ite_true]
    omega
  · simp [attemptForced, first]

def residualRowCount (candidateCount : Nat) (attempt : Fin 2) : Nat :=
  (32 - attemptForced candidateCount attempt) * candidateCount

theorem residual_row_count_le_2048 (candidateCount : Nat)
    (positive : 0 < candidateCount) (atMost : candidateCount ≤ 128)
    (attempt : Fin 2) : residualRowCount candidateCount attempt ≤ 2048 := by
  have forced := (attempt_forced_bounds candidateCount positive atMost attempt).1
  have remaining : 32 - attemptForced candidateCount attempt ≤ 16 := by omega
  unfold residualRowCount
  calc
    (32 - attemptForced candidateCount attempt) * candidateCount
        ≤ 16 * 128 := Nat.mul_le_mul remaining atMost
    _ = 2048 := by decide

/-- One source attempt computes one residual dot for every nullspace basis
vector and every residual row. Expanding each mathematical dot into its
2,176 GF(2) coordinate products gives the stated visit count. -/
def signatureBitTests {rows : Nat} (matrix values : Fin rows → Nat)
    (candidateCount : Nat) (attempt : Fin 2) : Nat :=
  2176 * ((basisList 2176 matrix values).length *
    residualRowCount candidateCount attempt)

theorem signature_bit_tests_le_9697230848 {rows : Nat}
    (matrix values : Fin rows → Nat) (candidateCount : Nat)
    (attempt : Fin 2) (positive : 0 < candidateCount)
    (atMost : candidateCount ≤ 128) :
    signatureBitTests matrix values candidateCount attempt ≤ 9697230848 := by
  have count := basis_list_count 2176 matrix values
  have basisBound : (basisList 2176 matrix values).length ≤ 2176 := by omega
  have rowBound := residual_row_count_le_2048 candidateCount positive atMost attempt
  unfold signatureBitTests
  calc
    2176 * ((basisList 2176 matrix values).length *
        residualRowCount candidateCount attempt)
        ≤ 2176 * (2176 * 2048) :=
          Nat.mul_le_mul_left 2176 (Nat.mul_le_mul basisBound rowBound)
    _ = 9697230848 := by decide

def allSignatureBitTests (rounds : Nat)
    (candidateCounts : Fin rounds → Nat)
    (rowCounts : Fin rounds → Fin 2 → Nat)
    (matrix values : (round : Fin rounds) → (attempt : Fin 2) →
      Fin (rowCounts round attempt) → Nat) : Nat :=
  ∑ round : Fin rounds, ∑ attempt : Fin 2,
    signatureBitTests (matrix round attempt) (values round attempt)
      (candidateCounts round) attempt

theorem all_signature_bit_tests_le (rounds : Nat)
    (candidateCounts : Fin rounds → Nat)
    (rowCounts : Fin rounds → Fin 2 → Nat)
    (matrix values : (round : Fin rounds) → (attempt : Fin 2) →
      Fin (rowCounts round attempt) → Nat)
    (roundBound : rounds ≤ 127)
    (positive : ∀ round, 0 < candidateCounts round)
    (candidateBound : ∀ round, candidateCounts round ≤ 128) :
    allSignatureBitTests rounds candidateCounts rowCounts matrix values ≤
      2463096635392 := by
  unfold allSignatureBitTests
  calc
    (∑ round : Fin rounds, ∑ attempt : Fin 2,
        signatureBitTests (matrix round attempt) (values round attempt)
          (candidateCounts round) attempt)
        ≤ ∑ _round : Fin rounds, ∑ _attempt : Fin 2, 9697230848 := by
          apply Finset.sum_le_sum
          intro round _
          apply Finset.sum_le_sum
          intro attempt _
          exact signature_bit_tests_le_9697230848
            (matrix round attempt) (values round attempt)
            (candidateCounts round) attempt
            (positive round) (candidateBound round)
    _ = rounds * (2 * 9697230848) := by simp
    _ ≤ 2463096635392 := by omega

theorem all_signature_bit_tests_from_recovery (observe : Nat → Bool)
    (knowledgeRows : Fin (recover observe).rounds → Nat)
    (knowledgeMatrix knowledgeValues :
      (round : Fin (recover observe).rounds) →
      Fin (knowledgeRows round) → Nat)
    (sourceRows : Fin (recover observe).rounds → Fin 2 → Nat)
    (sourceMatrix sourceValues :
      (round : Fin (recover observe).rounds) →
      (attempt : Fin 2) → Fin (sourceRows round attempt) → Nat)
    (activeRank : ∀ round,
      (Cryptopals.PackedAffineController.result 128
        (knowledgeMatrix round) (knowledgeValues round)).rank < 127) :
    allSignatureBitTests (recover observe).rounds
      (solverCandidateCounts (recover observe).rounds
        knowledgeRows knowledgeMatrix knowledgeValues)
      sourceRows sourceMatrix sourceValues ≤ 2463096635392 := by
  apply all_signature_bit_tests_le _ _ _ _ _ (recover_round_cap observe)
  · intro round
    have two := active_solver_candidate_count_ge_two
      ((recover observe).rounds) knowledgeRows knowledgeMatrix
      knowledgeValues round (activeRank round)
    omega
  · exact solver_candidate_count_le_128 _ knowledgeRows
      knowledgeMatrix knowledgeValues

end Cryptopals.GCM65FallbackSignatureVisits65
