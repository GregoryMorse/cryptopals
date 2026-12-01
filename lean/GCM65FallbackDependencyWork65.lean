import GCM65DependencyWork65

set_option autoImplicit false

namespace Cryptopals.GCM65FallbackDependencyWork65

open Cryptopals.GCM65DependencyWork65

/-- Source-shaped manual dependency-matrix cost for `outputs` selected tag
bits and `candidates` key vectors. Each of the 2,176 coefficients uses a
128-bit parity loop charged seven 128-bit primitives per iteration, then a
2,176-bit shift and OR to pack the row. -/
def dependencyBitUnits (outputs candidates : Nat) : Nat :=
  outputs * candidates * 2176 * (7 * 128 * 128 + 2 * 2176)

theorem affine_dependency_charge_matches :
    dependencyBitUnits 17 128 = dependencySourceShapeBitUnits := by
  rw [dependency_source_shape_bit_units_exact]
  decide

/-- Per recovery round, `_select_progress_window`/`SelectProgressWindow`
may build the preferred forced system (at most 31 tag rows), then the
16-row fallback. Each of its two attempts may also build a full 32-row
system in progress-window fallback and another during certification.
Short-circuited routes only reduce this budget: 31 + 16 + 4*32 = 175. -/
def roundDependencyBitUnits (candidateCount : Nat) : Nat :=
  dependencyBitUnits 175 candidateCount

theorem round_dependency_bit_units_cap (candidateCount : Nat)
    (candidateBound : candidateCount ≤ 128) :
    roundDependencyBitUnits candidateCount ≤ 5802295296000 := by
  unfold roundDependencyBitUnits dependencyBitUnits
  omega

def fallbackDependencyBitUnits (rounds : Nat)
    (candidateCounts : Fin rounds → Nat) : Nat :=
  ∑ round : Fin rounds, roundDependencyBitUnits (candidateCounts round)

/-- Conservative all-round bound. The rank-increase controller supplies
`rounds ≤ 127`; rank-nullity supplies at most 128 candidate directions per
round. These are explicit inputs rather than assumptions about one fixture. -/
theorem fallback_dependency_bit_units_cap (rounds : Nat)
    (candidateCounts : Fin rounds → Nat)
    (roundBound : rounds ≤ 127)
    (candidateBound : ∀ round, candidateCounts round ≤ 128) :
    fallbackDependencyBitUnits rounds candidateCounts ≤
      736891502592000 := by
  have each :
      fallbackDependencyBitUnits rounds candidateCounts ≤
        ∑ _round : Fin rounds, 5802295296000 := by
    unfold fallbackDependencyBitUnits
    apply Finset.sum_le_sum
    intro round _
    exact round_dependency_bit_units_cap _ (candidateBound round)
  have sumEq : (∑ _round : Fin rounds, 5802295296000) =
      rounds * 5802295296000 := by simp
  rw [sumEq] at each
  omega

end Cryptopals.GCM65FallbackDependencyWork65
