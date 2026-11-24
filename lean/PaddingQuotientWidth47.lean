import PaddingRefinementWork47

set_option autoImplicit false

namespace Cryptopals.PaddingQuotientWidth47

open PaddingIntervals PaddingOracleHostRefine PaddingOracleHostMerge
open PaddingRefinementWork47

/-- Number of integer candidates represented by the input interval list,
    counted with multiplicity if the input intervals overlap. -/
def intervalCapacity : List Interval → Nat
  | [] => 0
  | interval :: rest => (interval.2 - interval.1 + 1).toNat +
      intervalCapacity rest

/-- A canonical multiplier creates no more quotient positions for one valid
    interval than that interval has integer positions. -/
theorem quotientCount_le_capacity (interval : Interval)
    (multiplier modulus b : Int)
    (valid : interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus)
    (_nonnegativeMultiplier : 0 ≤ multiplier)
    (canonicalMultiplier : multiplier < modulus)
    (widthLeModulus : b ≤ modulus) :
    quotientCount interval multiplier modulus b ≤
      (interval.2 - interval.1 + 1).toNat := by
  let low := ceilDiv (interval.1 * multiplier - (3 * b - 1)) modulus
  let high := (interval.2 * multiplier - 2 * b) / modulus
  have lowProduct : interval.1 * multiplier - (3 * b - 1) ≤
      low * modulus := by
    exact (ceiling_division _ _ _ positiveModulus).mp (by omega)
  have highProduct : high * modulus ≤ interval.2 * multiplier - 2 * b := by
    exact (Int.le_ediv_iff_mul_le positiveModulus).mp (by omega)
  have spanPositive : 0 ≤ interval.2 - interval.1 := by omega
  have scaledSpan : (interval.2 - interval.1) * multiplier ≤
      (interval.2 - interval.1) * modulus :=
    Int.mul_le_mul_of_nonneg_left
      (by omega : multiplier ≤ modulus) spanPositive
  have highBound : high ≤ low + (interval.2 - interval.1) := by
    by_cases small : high ≤ low + (interval.2 - interval.1)
    · exact small
    · have gapSize : low + (interval.2 - interval.1) + 1 ≤ high := by omega
      have scaledGap := Int.mul_le_mul_of_nonneg_right gapSize
        (by omega : 0 ≤ modulus)
      have scaledGapExpanded : low * modulus +
          (interval.2 - interval.1) * modulus + modulus ≤
            high * modulus := by
        simpa only [Int.add_mul, Int.one_mul] using scaledGap
      have scaledSpanExpanded : interval.2 * multiplier -
          interval.1 * multiplier ≤
            (interval.2 - interval.1) * modulus := by
        simpa only [Int.sub_mul] using scaledSpan
      omega
  have lowLeFirst : low ≤ max 0 low := by
    simp only [Int.max_def]
    split <;> omega
  have countBound : high - max 0 low + 1 ≤
      interval.2 - interval.1 + 1 := by omega
  change (high - max 0 low + 1).toNat ≤
    (interval.2 - interval.1 + 1).toNat
  omega

/-- The quotient positions entered by a whole refinement are at most the
    integer capacity of its input intervals for a canonical multiplier. -/
theorem proposalCount_le_capacity (intervals : List Interval)
    (multiplier modulus b : Int)
    (valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus)
    (nonnegativeMultiplier : 0 ≤ multiplier)
    (canonicalMultiplier : multiplier < modulus)
    (widthLeModulus : b ≤ modulus) :
    proposalCount intervals multiplier modulus b ≤
      intervalCapacity intervals := by
  induction intervals with
  | nil => simp [proposalCount, intervalCapacity]
  | cons interval rest ih =>
      have headValid := valid interval (by simp)
      have tailValid : ∀ item ∈ rest, item.1 ≤ item.2 := by
        intro item member
        exact valid item (by simp [member])
      have headBound := quotientCount_le_capacity interval multiplier modulus b
        headValid positiveModulus nonnegativeMultiplier canonicalMultiplier
        widthLeModulus
      have tailBound := ih tailValid
      simp only [proposalCount, intervalCapacity]
      omega

/-- One actual refinement cannot retain more intervals than there were
    integer positions in its input interval list. This is a finite bound;
    interval capacity itself can be exponential in the input bit width. -/
theorem refine_length_le_capacity (intervals : List Interval)
    (multiplier modulus b : Int)
    (valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus)
    (nonnegativeMultiplier : 0 ≤ multiplier)
    (canonicalMultiplier : multiplier < modulus)
    (widthLeModulus : b ≤ modulus) :
    (refine intervals multiplier modulus b).length ≤
      intervalCapacity intervals := by
  exact Nat.le_trans (refine_length_le intervals multiplier modulus b)
    (proposalCount_le_capacity intervals multiplier modulus b valid
      positiveModulus nonnegativeMultiplier canonicalMultiplier widthLeModulus)

theorem refine_sort_comparisons_le_capacity_square (intervals : List Interval)
    (multiplier modulus b : Int)
    (valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus)
    (nonnegativeMultiplier : 0 ≤ multiplier)
    (canonicalMultiplier : multiplier < modulus)
    (widthLeModulus : b ≤ modulus) :
    (sortMeasured (rawRefine intervals multiplier modulus b)).2 ≤
      intervalCapacity intervals * intervalCapacity intervals := by
  have counted := refine_sort_comparisons_le intervals multiplier modulus b
  have capacityBound := proposalCount_le_capacity intervals multiplier modulus b
    valid positiveModulus nonnegativeMultiplier canonicalMultiplier
    widthLeModulus
  exact Nat.le_trans counted (Nat.mul_le_mul capacityBound capacityBound)

/-- The selected controller transition inherits the capacity bound if its
    multiplier is canonical and each input interval is valid. -/
theorem selectedStep_capacity (modulus b : Int)
    (state : PaddingOracleSourceTrace.State)
    (selection : PaddingSourceSingle.Search) (hit : Int)
    (valid : ∀ interval ∈ state.intervals, interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus)
    (nonnegativeHit : 0 ≤ hit) (canonicalHit : hit < modulus)
    (widthLeModulus : b ≤ modulus) :
    (PaddingSourceController.selectedStep modulus b state selection hit).after.length ≤
      intervalCapacity state.intervals := by
  exact Nat.le_trans
    (selectedStep_interval_count modulus b state selection hit)
    (proposalCount_le_capacity state.intervals hit modulus b valid
      positiveModulus nonnegativeHit canonicalHit widthLeModulus)

end Cryptopals.PaddingQuotientWidth47
