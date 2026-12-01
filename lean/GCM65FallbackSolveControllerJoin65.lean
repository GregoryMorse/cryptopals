import GCM65FallbackSolveWork65
import GCM65FallbackDependencyControllerJoin65

set_option autoImplicit false

namespace Cryptopals.GCM65FallbackSolveControllerJoin65

open Cryptopals.GCM65FallbackSolveWork65
open Cryptopals.GCM65FallbackDependencyRankJoin65
open Cryptopals.GCM64OptimizedController

/-- Source preferred-prefix rule, with `TAG_BITS - 1 = 31` and
`VARIABLES = 2,176`. The second source attempt is the fixed 16-row route. -/
def preferredForced (candidateCount : Nat) : Nat :=
  min 31 (2176 / candidateCount - 1)

theorem preferred_forced_le_31 (candidateCount : Nat) :
    preferredForced candidateCount ≤ 31 := by
  unfold preferredForced
  exact Nat.min_le_left _ _

/-- A nonempty nullspace of a 128-column system has at most 128 basis
vectors. Hence 2,176 divided by its size is at least 17, and the source
preferred prefix remains between 16 and 31. The second attempt uses 16. -/
theorem preferred_forced_ge_16 (candidateCount : Nat)
    (positive : 0 < candidateCount) (atMost : candidateCount ≤ 128) :
    16 ≤ preferredForced candidateCount := by
  have product : 17 * candidateCount ≤ 2176 := by omega
  have quotient : 17 ≤ 2176 / candidateCount :=
    (Nat.le_div_iff_mul_le positive).2 product
  unfold preferredForced
  omega

theorem preferred_window_width_le_17 (candidateCount : Nat)
    (positive : 0 < candidateCount) (atMost : candidateCount ≤ 128) :
    33 - preferredForced candidateCount ≤ 17 := by
  have lower := preferred_forced_ge_16 candidateCount positive atMost
  omega

theorem active_solver_window_width_le_17 (rounds : Nat)
    (rowCounts : Fin rounds → Nat)
    (matrix values : (round : Fin rounds) → Fin (rowCounts round) → Nat)
    (round : Fin rounds)
    (activeRank :
      (Cryptopals.PackedAffineController.result 128
        (matrix round) (values round)).rank < 127) :
    33 - preferredForced
      (solverCandidateCounts rounds rowCounts matrix values round) ≤ 17 := by
  have atLeastTwo := active_solver_candidate_count_ge_two
    rounds rowCounts matrix values round activeRank
  exact preferred_window_width_le_17 _ (by omega)
    (solver_candidate_count_le_128 rounds rowCounts matrix values round)

theorem fallback_solve_from_recovery (observe : Nat → Bool)
    (rowCounts : Fin (recover observe).rounds → Nat)
    (matrix values : (round : Fin (recover observe).rounds) →
      Fin (rowCounts round) → Nat) :
    let candidates := solverCandidateCounts (recover observe).rounds
      rowCounts matrix values
    fallbackSolveBudget (recover observe).rounds candidates
      (fun round => preferredForced (candidates round)) ≤
        110957515407360 := by
  dsimp only
  exact fallback_solve_budget_cap (recover observe).rounds
    (solverCandidateCounts (recover observe).rounds rowCounts matrix values)
    (fun round => preferredForced
      (solverCandidateCounts (recover observe).rounds rowCounts matrix values round))
    (recover_round_cap observe)
    (solver_candidate_count_le_128 (recover observe).rounds rowCounts matrix values)
    (fun round => preferred_forced_le_31 _)

end Cryptopals.GCM65FallbackSolveControllerJoin65
