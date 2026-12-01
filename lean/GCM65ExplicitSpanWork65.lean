import GCM64PackedSignatureSpan
import GCM65FallbackSolveControllerJoin65

set_option autoImplicit false

/-! Mathematical work certificate for the explicit-span reference fallback.
The host loops return before the seventeenth span expansion. This module
charges the XOR-image visits; signature construction and membership/hash
lookups are separate obligations in the complete Challenge 65 work join. -/
namespace Cryptopals.GCM65ExplicitSpanWork65

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM65FallbackSolveControllerJoin65
open Cryptopals.GCM65FallbackDependencyRankJoin65
open Cryptopals.GCM64OptimizedController

/-- Source-shaped accepted signatures that actually trigger a span expansion.
The signature which reaches `width` returns the selected window first. -/
def expandedValues (width : Nat) : List Nat → Finset Nat → Nat → List Nat
  | [], _, _ => []
  | value :: rest, sums, selected =>
      if value ∈ sums then expandedValues width rest sums selected
      else if selected + 1 = width then []
      else value :: expandedValues width rest
        (packedStep sums value) (selected + 1)

theorem expandedValues_length_le (width : Nat) (values : List Nat)
    (sums : Finset Nat) (selected : Nat) (beforeReturn : selected < width) :
    (expandedValues width values sums selected).length ≤
      width - 1 - selected := by
  induction values generalizing sums selected with
  | nil => simp [expandedValues]
  | cons value rest ih =>
      by_cases member : value ∈ sums
      · simp only [expandedValues, member, ite_true]
        exact ih sums selected beforeReturn
      · by_cases final : selected + 1 = width
        · simp [expandedValues, member, final]
        · have next : selected + 1 < width := by omega
          simp only [expandedValues, member, ite_false, final,
            List.length_cons]
          have tail := ih (packedStep sums value) (selected + 1) next
          omega

theorem source_expanded_values_le_16 (width : Nat) (values : List Nat)
    (positive : 0 < width) (widthBound : width ≤ 17) :
    (expandedValues width values ({0} : Finset Nat) 0).length ≤ 16 := by
  have generic := expandedValues_length_le width values
    ({0} : Finset Nat) 0 positive
  omega

def spanXorBitWork (rounds : Nat)
    (expanded : Fin rounds → Fin 2 → List Nat) : Nat :=
  ∑ round : Fin rounds, ∑ attempt : Fin 2,
    2048 * packedVisitWork (expanded round attempt) ({0} : Finset Nat)

theorem span_xor_bit_work_le (rounds : Nat)
    (expanded : Fin rounds → Fin 2 → List Nat)
    (roundBound : rounds ≤ 127)
    (expansionBound : ∀ round attempt,
      (expanded round attempt).length ≤ 16) :
    spanXorBitWork rounds expanded ≤ 34090782720 := by
  have each (round : Fin rounds) (attempt : Fin 2) :
      2048 * packedVisitWork (expanded round attempt) ({0} : Finset Nat)
        ≤ 2048 * 65535 :=
    Nat.mul_le_mul_left 2048
      (packedVisitWork_le_65535 _ (expansionBound round attempt))
  unfold spanXorBitWork
  calc
    (∑ round : Fin rounds, ∑ attempt : Fin 2,
        2048 * packedVisitWork (expanded round attempt) ({0} : Finset Nat))
        ≤ ∑ _round : Fin rounds, ∑ _attempt : Fin 2, 2048 * 65535 := by
          apply Finset.sum_le_sum
          intro round _
          apply Finset.sum_le_sum
          intro attempt _
          exact each round attempt
    _ = rounds * (2 * (2048 * 65535)) := by simp
    _ ≤ 34090782720 := by omega

theorem source_span_xor_bit_work_le (rounds : Nat)
    (width : Fin rounds → Fin 2 → Nat)
    (signatures : Fin rounds → Fin 2 → List Nat)
    (roundBound : rounds ≤ 127)
    (widthPositive : ∀ round attempt, 0 < width round attempt)
    (widthBound : ∀ round attempt, width round attempt ≤ 17) :
    spanXorBitWork rounds
      (fun round attempt => expandedValues (width round attempt)
        (signatures round attempt) ({0} : Finset Nat) 0) ≤
      34090782720 := by
  apply span_xor_bit_work_le rounds _ roundBound
  intro round attempt
  exact source_expanded_values_le_16 _ _
    (widthPositive round attempt) (widthBound round attempt)

/-- Attempt zero uses the preferred source prefix; attempt one uses the
fixed sixteen-row prefix. Short-circuiting the second attempt saves work. -/
def sourceAttemptWidth (candidateCount : Nat) (attempt : Fin 2) : Nat :=
  if attempt.val = 0 then 33 - preferredForced candidateCount else 17

theorem source_attempt_width_bounds (candidateCount : Nat)
    (positive : 0 < candidateCount) (candidateBound : candidateCount ≤ 128)
    (attempt : Fin 2) :
    0 < sourceAttemptWidth candidateCount attempt ∧
      sourceAttemptWidth candidateCount attempt ≤ 17 := by
  have lower := preferred_forced_ge_16 candidateCount positive candidateBound
  have upper := preferred_forced_le_31 candidateCount
  by_cases first : attempt.val = 0
  · simp only [sourceAttemptWidth, first, ite_true]
    omega
  · simp [sourceAttemptWidth, first]

theorem source_span_xor_bit_work_from_recovery (observe : Nat → Bool)
    (rowCounts : Fin (recover observe).rounds → Nat)
    (matrix values : (round : Fin (recover observe).rounds) →
      Fin (rowCounts round) → Nat)
    (signatures : Fin (recover observe).rounds → Fin 2 → List Nat)
    (activeRank : ∀ round,
      (Cryptopals.PackedAffineController.result 128
        (matrix round) (values round)).rank < 127) :
    spanXorBitWork (recover observe).rounds
      (fun round attempt =>
        expandedValues
          (sourceAttemptWidth
            (solverCandidateCounts (recover observe).rounds
              rowCounts matrix values round) attempt)
          (signatures round attempt) ({0} : Finset Nat) 0) ≤
      34090782720 := by
  have activeCount (round : Fin (recover observe).rounds) :
      0 < solverCandidateCounts (recover observe).rounds
        rowCounts matrix values round := by
    have two := active_solver_candidate_count_ge_two
      ((recover observe).rounds) rowCounts matrix values round
      (activeRank round)
    omega
  apply source_span_xor_bit_work_le _ _ _ (recover_round_cap observe)
  · intro round attempt
    exact (source_attempt_width_bounds _
      (activeCount round)
      (solver_candidate_count_le_128 _ rowCounts matrix values round)
      attempt).1
  · intro round attempt
    exact (source_attempt_width_bounds _
      (activeCount round)
      (solver_candidate_count_le_128 _ rowCounts matrix values round)
      attempt).2

end Cryptopals.GCM65ExplicitSpanWork65
