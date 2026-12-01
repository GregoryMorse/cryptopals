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

theorem fallback_solve_from_recovery (observe : Nat → Bool)
    (rowCounts : Fin (recover observe).rounds → Nat)
    (matrix values : (round : Fin (recover observe).rounds) →
      Fin (rowCounts round) → Nat) :
    let candidates := solverCandidateCounts (recover observe).rounds
      rowCounts matrix values
    fallbackSolveBudget (recover observe).rounds candidates
      (fun round => preferredForced (candidates round)) ≤
        60875632823040 := by
  dsimp only
  exact fallback_solve_budget_cap (recover observe).rounds
    (solverCandidateCounts (recover observe).rounds rowCounts matrix values)
    (fun round => preferredForced
      (solverCandidateCounts (recover observe).rounds rowCounts matrix values round))
    (recover_round_cap observe)
    (solver_candidate_count_le_128 (recover observe).rounds rowCounts matrix values)
    (fun round => preferred_forced_le_31 _)

end Cryptopals.GCM65FallbackSolveControllerJoin65
