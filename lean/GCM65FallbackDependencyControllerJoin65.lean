import GCM65FallbackDependencyRankJoin65
import GCM64OptimizedController

set_option autoImplicit false

namespace Cryptopals.GCM65FallbackDependencyControllerJoin65

open Cryptopals.GCM65FallbackDependencyWork65
open Cryptopals.GCM65FallbackDependencyRankJoin65
open Cryptopals.GCM64OptimizedController

/-- Instantiate both remaining count premises from the checked 127-round
controller and the generic 128-column nullspace rank-nullity identity.
The host-to-controller trace remains a separate source correspondence. -/
theorem fallback_dependency_from_recovery (observe : Nat → Bool)
    (rowCounts : Fin (recover observe).rounds → Nat)
    (matrix values : (round : Fin (recover observe).rounds) →
      Fin (rowCounts round) → Nat) :
    fallbackDependencyBitUnits (recover observe).rounds
      (solverCandidateCounts (recover observe).rounds rowCounts matrix values) ≤
        736891502592000 := by
  exact fallback_dependency_from_packed_solver (recover observe).rounds
    rowCounts matrix values (recover_round_cap observe)

end Cryptopals.GCM65FallbackDependencyControllerJoin65
