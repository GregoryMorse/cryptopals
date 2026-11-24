import PaddingAdaptiveRefine47
import PaddingCanonicalHistory47

set_option autoImplicit false

namespace Cryptopals.PaddingAdaptiveCanonical47

open PaddingIntervals PaddingOracleHistory PaddingOracleHostMerge
open PaddingQuotientWidth47 PaddingRefinementWork47
open PaddingAdaptiveRefine47 PaddingCanonicalMultiplier47

/-- The adaptive choice is no worse than the capacity bound for a canonical
    multiplier, and can be strictly cheaper when reflection helps. -/
theorem adaptiveProposalCount_le_capacity (intervals : List Interval)
    (multiplier modulus b : Int)
    (valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus)
    (nonnegativeMultiplier : 0 ≤ multiplier)
    (canonicalMultiplier : multiplier < modulus)
    (widthLeModulus : b ≤ modulus) :
    adaptiveProposalCount intervals multiplier modulus b ≤
      intervalCapacity intervals := by
  have raw := proposalCount_le_capacity intervals multiplier modulus b
    valid positiveModulus nonnegativeMultiplier canonicalMultiplier
    widthLeModulus
  exact Nat.le_trans (Nat.min_le_left _ _) raw

theorem adaptiveRefine_length_le_capacity (intervals : List Interval)
    (multiplier modulus b : Int)
    (valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus)
    (nonnegativeMultiplier : 0 ≤ multiplier)
    (canonicalMultiplier : multiplier < modulus)
    (widthLeModulus : b ≤ modulus) :
    (adaptiveRefine intervals multiplier modulus b).length ≤
      intervalCapacity intervals := by
  exact Nat.le_trans (adaptiveRefine_length_le intervals multiplier modulus b)
    (adaptiveProposalCount_le_capacity intervals multiplier modulus b valid
      positiveModulus nonnegativeMultiplier canonicalMultiplier widthLeModulus)

theorem adaptiveSort_comparisons_le_capacity_square (intervals : List Interval)
    (multiplier modulus b : Int)
    (valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus)
    (nonnegativeMultiplier : 0 ≤ multiplier)
    (canonicalMultiplier : multiplier < modulus)
    (widthLeModulus : b ≤ modulus) :
    adaptiveSortComparisons intervals multiplier modulus b ≤
      intervalCapacity intervals * intervalCapacity intervals := by
  have count := adaptiveProposalCount_le_capacity intervals multiplier modulus b
    valid positiveModulus nonnegativeMultiplier canonicalMultiplier
    widthLeModulus
  exact Nat.le_trans (adaptiveSort_comparisons_le intervals multiplier modulus b)
    (Nat.mul_le_mul count count)

def adaptiveCanonicalRefine (intervals : List Interval)
    (multiplier modulus b : Int) : List Interval :=
  adaptiveRefine intervals (multiplier % modulus) modulus b

/-- A successful query supplies the nonzero-residue premise. Normalization
    and adaptive representative selection preserve all candidate messages. -/
theorem adaptiveCanonicalRefine_exact_of_accepted
    (intervals : List Interval) (multiplier modulus b witness : Int)
    (positiveMultiplier : 0 < multiplier)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b)
    (threeB : 3 * b ≤ modulus)
    (accepted : PrefixAccepted (witness * multiplier) modulus b) :
    ∀ message, 0 ≤ message →
      (ContainsAny (adaptiveCanonicalRefine intervals multiplier modulus b)
        message ↔
       ContainsAny (refine intervals multiplier modulus b) message) := by
  intro message nonnegativeMessage
  have remainderPositive := accepted_multiplier_remainder_positive
    witness multiplier modulus b positiveB positiveModulus accepted
  have remainderBelow := Int.emod_lt_of_pos multiplier positiveModulus
  have adaptive := adaptiveRefine_exact intervals (multiplier % modulus)
    modulus b message remainderPositive remainderBelow positiveB threeB
    nonnegativeMessage
  have original := (refine_exact intervals multiplier modulus b message).trans
    (candidate_after_iff intervals multiplier modulus b message
      positiveMultiplier positiveModulus nonnegativeMessage positiveB threeB)
  change ContainsAny (adaptiveRefine intervals (multiplier % modulus)
    modulus b) message ↔ _
  rw [adaptive, original]
  constructor
  · rintro ⟨inside, acceptedRemainder⟩
    exact ⟨inside, (prefix_multiplier_mod message multiplier modulus b).mpr
      acceptedRemainder⟩
  · rintro ⟨inside, acceptedOriginal⟩
    exact ⟨inside, (prefix_multiplier_mod message multiplier modulus b).mp
      acceptedOriginal⟩

theorem adaptiveCanonicalRefine_represents (intervals : List Interval)
    (history : List Int) (multiplier modulus b witness : Int)
    (positiveMultiplier : 0 < multiplier)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b)
    (threeB : 3 * b ≤ modulus)
    (old : Represents intervals history modulus b)
    (accepted : PrefixAccepted (witness * multiplier) modulus b) :
    Represents (adaptiveCanonicalRefine intervals multiplier modulus b)
      (multiplier :: history) modulus b := by
  have original := refine_represents intervals history multiplier modulus b
    positiveMultiplier positiveModulus positiveB threeB old
  intro message range
  rw [adaptiveCanonicalRefine_exact_of_accepted intervals multiplier
    modulus b witness positiveMultiplier positiveModulus positiveB threeB
    accepted message range.1]
  exact original message range

theorem adaptiveCanonicalRefine_length_le_capacity
    (intervals : List Interval) (multiplier modulus b : Int)
    (valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus) (widthLeModulus : b ≤ modulus) :
    (adaptiveCanonicalRefine intervals multiplier modulus b).length ≤
      intervalCapacity intervals := by
  have nonnegative := Int.emod_nonneg multiplier (by omega : modulus ≠ 0)
  have below := Int.emod_lt_of_pos multiplier positiveModulus
  exact adaptiveRefine_length_le_capacity intervals (multiplier % modulus)
    modulus b valid positiveModulus nonnegative below widthLeModulus

theorem adaptiveCanonicalSort_comparisons_le_capacity_square
    (intervals : List Interval) (multiplier modulus b : Int)
    (valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus) (widthLeModulus : b ≤ modulus) :
    adaptiveSortComparisons intervals (multiplier % modulus) modulus b ≤
      intervalCapacity intervals * intervalCapacity intervals := by
  have nonnegative := Int.emod_nonneg multiplier (by omega : modulus ≠ 0)
  have below := Int.emod_lt_of_pos multiplier positiveModulus
  exact adaptiveSort_comparisons_le_capacity_square intervals
    (multiplier % modulus) modulus b valid positiveModulus nonnegative
    below widthLeModulus

/-- A mathematical selected step carrying the actual query multiplier and
    the adaptive canonical interval set. -/
def adaptiveCanonicalSelectedStep (modulus b : Int)
    (state : PaddingOracleSourceTrace.State)
    (selection : PaddingSourceSingle.Search) (hit : Int) :
    PaddingOracleSourceTrace.Step :=
  ⟨selection.bands, hit,
    adaptiveCanonicalRefine state.intervals hit modulus b,
    state.queries + selection.calls⟩

theorem adaptiveCanonical_next_state_frame
    (state : PaddingOracleSourceTrace.State) (history : List Int)
    (selection : PaddingSourceSingle.Search)
    (hit witness modulus b : Int)
    (positiveHit : 0 < hit) (positiveModulus : 0 < modulus)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (valid : ∀ interval ∈ state.intervals, interval.1 ≤ interval.2)
    (old : Represents state.intervals history modulus b)
    (accepted : PrefixAccepted (witness * hit) modulus b) :
    let next := PaddingOracleSourceTrace.nextState state
      (adaptiveCanonicalSelectedStep modulus b state selection hit)
    Represents next.intervals (hit :: history) modulus b ∧
      next.intervals.length ≤ intervalCapacity state.intervals ∧
      next.queries = state.queries + selection.calls ∧
      next.previous = some hit := by
  have represented := adaptiveCanonicalRefine_represents state.intervals
    history hit modulus b witness positiveHit positiveModulus positiveB
    threeB old accepted
  have capacity := adaptiveCanonicalRefine_length_le_capacity state.intervals
    hit modulus b valid positiveModulus (by omega : b ≤ modulus)
  exact ⟨represented, capacity, rfl, rfl⟩

end Cryptopals.PaddingAdaptiveCanonical47
