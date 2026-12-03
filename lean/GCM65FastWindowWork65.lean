import GCM65ParametricFallbackVisits65

set_option autoImplicit false

/-! Account for the source fast progress-window construction before the
explicit span reference: variable-effect dots and bit packing, selected-basis
XORs, and highest-pivot reduction. Every category uses the full fixed width
for a conservative manual-bit implementation. -/
namespace Cryptopals.GCM65FastWindowWork65

open Cryptopals.GCM65FallbackSignatureVisits65
open Cryptopals.GCM65ParametricFallbackVisits65
open Cryptopals.GCM64ParametricRecoveryTrace
open Cryptopals.GCM64ParametricRecovery

def fastWindowBitUnits (candidateCount basisCount : Nat)
    (attempt : Fin 2) : Nat :=
  2176 * residualRowCount candidateCount attempt * 3072 +
  basisCount * 2176 * 33792 +
  basisCount * 2048 * 18432

theorem fast_window_bit_units_cap (candidateCount basisCount : Nat)
    (attempt : Fin 2)
    (positive : 0 < candidateCount) (candidateBound : candidateCount <= 128)
    (basisBound : basisCount <= 2176) :
    fastWindowBitUnits candidateCount basisCount attempt <=
      255835766784 := by
  have rows := residual_row_count_le_2048 candidateCount
    positive candidateBound attempt
  unfold fastWindowBitUnits
  omega

def allFastWindowBitUnits (rounds : Nat)
    (candidateCounts : Fin rounds -> Nat)
    (basisCounts : Fin rounds -> Fin 2 -> Nat) : Nat :=
  ∑ round : Fin rounds, ∑ attempt : Fin 2,
    fastWindowBitUnits (candidateCounts round)
      (basisCounts round attempt) attempt

theorem all_fast_window_bit_units_cap (rounds : Nat)
    (candidateCounts : Fin rounds -> Nat)
    (basisCounts : Fin rounds -> Fin 2 -> Nat)
    (roundBound : rounds <= 127)
    (positive : forall round, 0 < candidateCounts round)
    (candidateBound : forall round, candidateCounts round <= 128)
    (basisBound : forall round attempt, basisCounts round attempt <= 2176) :
    allFastWindowBitUnits rounds candidateCounts basisCounts <=
      64982284763136 := by
  have each :
      allFastWindowBitUnits rounds candidateCounts basisCounts <=
        ∑ _round : Fin rounds, ∑ _attempt : Fin 2,
          255835766784 := by
    unfold allFastWindowBitUnits
    apply Finset.sum_le_sum
    intro round _
    apply Finset.sum_le_sum
    intro attempt _
    exact fast_window_bit_units_cap _ _ attempt
      (positive round) (candidateBound round) (basisBound round attempt)
  have total :
      (∑ _round : Fin rounds, ∑ _attempt : Fin 2,
        255835766784) = rounds * (2 * 255835766784) := by simp
  rw [total] at each
  omega

end Cryptopals.GCM65FastWindowWork65
