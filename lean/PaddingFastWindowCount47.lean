import PaddingFloorSumEuclid47

set_option autoImplicit false

namespace Cryptopals.PaddingFastWindowCount47

open scoped BigOperators
open PaddingFloorWindowCount47 PaddingFloorSumEuclid47

/-- Exact count of candidates in a modular residue window, computed through
two Euclidean floor sums rather than a scan of the candidate prefix. -/
def fastWindowCount (count modulus multiplier lower upper : Nat) : Nat :=
  fastFloorSum count modulus multiplier (modulus - lower) -
    fastFloorSum count modulus multiplier (modulus - (upper + 1))

theorem fast_window_count_correct (count modulus multiplier lower upper : Nat)
    (positive : 0 < modulus) (ordered : lower ≤ upper)
    (upperBound : upper < modulus) :
    fastWindowCount count modulus multiplier lower upper =
      (windowHits multiplier modulus lower upper count).card := by
  have lowerBound : lower ≤ modulus := by omega
  have upperPlusBound : upper + 1 ≤ modulus := by omega
  have quotientOrder (candidate : Nat) :
      (candidate * multiplier + (modulus - (upper + 1))) / modulus ≤
        (candidate * multiplier + (modulus - lower)) / modulus := by
    apply Nat.div_le_div_right
    omega
  have sumDifference :
      (∑ candidate ∈ Finset.range count,
        ((candidate * multiplier + (modulus - lower)) / modulus -
          (candidate * multiplier + (modulus - (upper + 1))) / modulus)) =
        floorSum count modulus multiplier (modulus - lower) -
          floorSum count modulus multiplier (modulus - (upper + 1)) := by
    simpa only [floorSum, Nat.mul_comm multiplier] using
      (Finset.sum_tsub_distrib (Finset.range count)
        (fun candidate member => quotientOrder candidate))
  unfold fastWindowCount
  rw [fastFloorSum_correct modulus count multiplier (modulus - lower) positive,
    fastFloorSum_correct modulus count multiplier
      (modulus - (upper + 1)) positive]
  rw [← sumDifference]
  calc
    (∑ candidate ∈ Finset.range count,
        ((candidate * multiplier + (modulus - lower)) / modulus -
          (candidate * multiplier + (modulus - (upper + 1))) / modulus)) =
        ∑ candidate ∈ Finset.range count,
          ((candidate * multiplier + modulus - lower) / modulus -
            (candidate * multiplier + modulus - (upper + 1)) / modulus) := by
              apply Finset.sum_congr rfl
              intro candidate _
              rw [Nat.add_sub_assoc lowerBound,
                Nat.add_sub_assoc upperPlusBound]
    _ = (windowHits multiplier modulus lower upper count).card :=
      (window_count_floor_sum multiplier modulus lower upper count
        positive ordered upperBound).symm

def windowHitsBetween (multiplier modulus lower upper first stop : Nat) : Finset Nat :=
  windowHits multiplier modulus lower upper stop \
    windowHits multiplier modulus lower upper first

theorem window_hits_subset (multiplier modulus lower upper first stop : Nat)
    (ordered : first ≤ stop) :
    windowHits multiplier modulus lower upper first ⊆
      windowHits multiplier modulus lower upper stop := by
  intro candidate member
  simpa only [windowHits, Finset.mem_filter, Finset.mem_range] using
    ⟨lt_of_lt_of_le (Finset.mem_range.mp (Finset.mem_filter.mp member).1)
        ordered,
      (Finset.mem_filter.mp member).2⟩

/-- The set difference selects precisely the candidates in `[first, stop)`
whose product residues are in the inclusive window. -/
theorem window_hits_between_mem (multiplier modulus lower upper first stop candidate : Nat) :
    candidate ∈ windowHitsBetween multiplier modulus lower upper first stop ↔
      first ≤ candidate ∧ candidate < stop ∧
        lower ≤ (candidate * multiplier) % modulus ∧
          (candidate * multiplier) % modulus ≤ upper := by
  simp only [windowHitsBetween, windowHits, Finset.mem_sdiff,
    Finset.mem_filter, Finset.mem_range]
  omega

/-- Two Euclidean prefix counts give an exact count for any half-open
candidate interval. -/
theorem fast_window_interval_correct (multiplier modulus lower upper first stop : Nat)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus) (intervalOrdered : first ≤ stop) :
    fastWindowCount stop modulus multiplier lower upper -
      fastWindowCount first modulus multiplier lower upper =
        (windowHitsBetween multiplier modulus lower upper first stop).card := by
  rw [fast_window_count_correct stop modulus multiplier lower upper
    positive windowOrdered upperBound,
    fast_window_count_correct first modulus multiplier lower upper
      positive windowOrdered upperBound]
  exact (Finset.card_sdiff_of_subset
    (window_hits_subset multiplier modulus lower upper first stop
      intervalOrdered)).symm

end Cryptopals.PaddingFastWindowCount47
