import GCM65SolverBitWork65

set_option autoImplicit false

namespace Cryptopals.GCM65FallbackSolveWork65

open Cryptopals.GCM65SolverBitWork65
open Cryptopals.PackedAffineWork

/-- Source-shaped fixed-width charge for one 2,176-column packed solve with
`rows` equations, from the generic controller visit bound and the separately
checked source-loop primitive accounting. -/
def solveRowBitBudget (rows : Nat) : Nat :=
  2177 * 5 * ((2 * 2176 + 2) * rows + 2176 ^ 2 + 3 * 2176)

theorem packed_solve_bit_units_le {rows : Nat}
    (matrix values : Fin rows → Nat) :
    sourceShapeBitUnits 2176 matrix values ≤ solveRowBitBudget rows := by
  have source := source_shape_bit_units_le 2176 matrix values
  have visits := complete_visit_bound 2176 matrix values
  unfold solveRowBitBudget
  omega

theorem bounded_solve_bit_units_le {rows : Nat}
    (matrix values : Fin rows → Nat) (rowBound : rows ≤ 3968) :
    sourceShapeBitUnits 2176 matrix values ≤ 239667845760 := by
  have cost := packed_solve_bit_units_le matrix values
  calc
    sourceShapeBitUnits 2176 matrix values ≤ solveRowBitBudget rows := cost
    _ ≤ solveRowBitBudget 3968 := by
      unfold solveRowBitBudget
      apply Nat.mul_le_mul_left
      apply Nat.add_le_add_right
      apply Nat.add_le_add_right
      exact Nat.mul_le_mul_left _ rowBound
    _ = 239667845760 := by decide

/-- The first recovery attempt uses at most 31 forced tag rows. The second
uses 16; the candidate basis has at most 128 vectors. Both attempts solve
homogeneous systems, and a short-circuited second attempt only saves work. -/
def roundSolveBudget (candidateCount preferredForced : Nat) : Nat :=
  solveRowBitBudget (preferredForced * candidateCount) +
    solveRowBitBudget (16 * candidateCount)

theorem round_solve_budget_cap (candidateCount preferredForced : Nat)
    (candidateBound : candidateCount ≤ 128)
    (forcedBound : preferredForced ≤ 31) :
    roundSolveBudget candidateCount preferredForced ≤ 479335691520 := by
  unfold roundSolveBudget solveRowBitBudget
  have firstRows : preferredForced * candidateCount ≤ 3968 := by
    calc
      preferredForced * candidateCount ≤ 31 * 128 :=
        Nat.mul_le_mul forcedBound candidateBound
      _ = 3968 := by decide
  have secondRows : 16 * candidateCount ≤ 3968 := by omega
  omega

def fallbackSolveBudget (rounds : Nat)
    (candidateCounts preferredForced : Fin rounds → Nat) : Nat :=
  ∑ round : Fin rounds,
    roundSolveBudget (candidateCounts round) (preferredForced round)

theorem fallback_solve_budget_cap (rounds : Nat)
    (candidateCounts preferredForced : Fin rounds → Nat)
    (roundBound : rounds ≤ 127)
    (candidateBound : ∀ round, candidateCounts round ≤ 128)
    (forcedBound : ∀ round, preferredForced round ≤ 31) :
    fallbackSolveBudget rounds candidateCounts preferredForced ≤
      60875632823040 := by
  have each :
      fallbackSolveBudget rounds candidateCounts preferredForced ≤
        ∑ _round : Fin rounds, 479335691520 := by
    unfold fallbackSolveBudget
    apply Finset.sum_le_sum
    intro round _
    exact round_solve_budget_cap _ _
      (candidateBound round) (forcedBound round)
  have sumEq : (∑ _round : Fin rounds, 479335691520) =
      rounds * 479335691520 := by simp
  rw [sumEq] at each
  omega

end Cryptopals.GCM65FallbackSolveWork65
