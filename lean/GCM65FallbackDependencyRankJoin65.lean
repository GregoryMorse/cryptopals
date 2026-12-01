import GCM65FallbackDependencyWork65
import PackedAffineComplete

set_option autoImplicit false

namespace Cryptopals.GCM65FallbackDependencyRankJoin65

open Cryptopals.GCM65FallbackDependencyWork65
open Cryptopals.PackedAffineComplete
open Cryptopals.PackedAffineSolver
open Cryptopals.PackedAffineController

/-- Candidate count supplied by the generic 128-column packed nullspace
solver for each round's admitted matrix. Row counts may vary by round. -/
def solverCandidateCounts (rounds : Nat)
    (rowCounts : Fin rounds → Nat)
    (matrix values : (round : Fin rounds) → Fin (rowCounts round) → Nat) :
    Fin rounds → Nat :=
  fun round => (basisList 128 (matrix round) (values round)).length

theorem solver_candidate_count_le_128 (rounds : Nat)
    (rowCounts : Fin rounds → Nat)
    (matrix values : (round : Fin rounds) → Fin (rowCounts round) → Nat)
    (round : Fin rounds) :
    solverCandidateCounts rounds rowCounts matrix values round ≤ 128 := by
  have count := basis_list_count 128 (matrix round) (values round)
  unfold solverCandidateCounts
  omega

theorem active_solver_candidate_count_ge_two (rounds : Nat)
    (rowCounts : Fin rounds → Nat)
    (matrix values : (round : Fin rounds) → Fin (rowCounts round) → Nat)
    (round : Fin rounds)
    (activeRank : (result 128 (matrix round) (values round)).rank < 127) :
    2 ≤ solverCandidateCounts rounds rowCounts matrix values round := by
  have count := basis_list_count 128 (matrix round) (values round)
  unfold solverCandidateCounts
  omega

theorem fallback_dependency_from_packed_solver (rounds : Nat)
    (rowCounts : Fin rounds → Nat)
    (matrix values : (round : Fin rounds) → Fin (rowCounts round) → Nat)
    (roundBound : rounds ≤ 127) :
    fallbackDependencyBitUnits rounds
      (solverCandidateCounts rounds rowCounts matrix values) ≤
        736891502592000 := by
  exact fallback_dependency_bit_units_cap rounds
    (solverCandidateCounts rounds rowCounts matrix values) roundBound
    (solver_candidate_count_le_128 rounds rowCounts matrix values)

end Cryptopals.GCM65FallbackDependencyRankJoin65
