import PaddingFirstStepWork47

set_option autoImplicit false

namespace Cryptopals.PaddingMultiLinearWork47

open PaddingIntervals PaddingRefinementWork47 PaddingWindowWork47
open PaddingOracleSourceTrace PaddingSourceController
open PaddingFirstStepWork47
open PaddingAdaptiveRefine47

theorem interval_quotient_count_le_multiplier_succ (interval : Interval)
    (b modulus multiplier : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧
      interval.2 < 3 * b)
    (nonnegativeMultiplier : 0 ≤ multiplier) :
    quotientCount interval multiplier modulus b ≤ multiplier.toNat + 1 := by
  have positiveModulus : 0 < modulus := by omega
  let first := max 0
    (ceilDiv (interval.1 * multiplier - (3 * b - 1)) modulus)
  let last := (interval.2 * multiplier - 2 * b) / modulus
  have ceiling := (ceiling_division
    (interval.1 * multiplier - (3 * b - 1)) modulus
    (ceilDiv (interval.1 * multiplier - (3 * b - 1)) modulus)
    positiveModulus).mp (by omega :
      ceilDiv (interval.1 * multiplier - (3 * b - 1)) modulus ≤
        ceilDiv (interval.1 * multiplier - (3 * b - 1)) modulus)
  have ceilingBelow :
      interval.1 * multiplier - (3 * b - 1) ≤ first * modulus := by
    have firstAbove :
        ceilDiv (interval.1 * multiplier - (3 * b - 1)) modulus ≤ first := by
      dsimp [first]
      omega
    have scaled := Int.mul_le_mul_of_nonneg_right firstAbove
      (by omega : 0 ≤ modulus)
    omega
  have widthLe : interval.2 - interval.1 ≤ modulus := by omega
  have widthScaled := Int.mul_le_mul_of_nonneg_right widthLe
    nonnegativeMultiplier
  have numeratorIdentity :
      interval.2 * multiplier - 2 * b =
        (interval.1 * multiplier - (3 * b - 1)) +
          (interval.2 - interval.1) * multiplier + (b - 1) := by ring
  have numeratorBelow :
      interval.2 * multiplier - 2 * b <
        (first + multiplier + 1) * modulus := by
    rw [numeratorIdentity]
    have tail : b - 1 < modulus := by omega
    have expanded : (first + multiplier + 1) * modulus =
        first * modulus + modulus * multiplier + modulus := by ring
    rw [expanded]
    omega
  have lastBound : last ≤ first + multiplier := by
    by_contra opposite
    have lower : first + multiplier + 1 ≤ last := by omega
    have scaled := (Int.le_ediv_iff_mul_le positiveModulus).mp lower
    omega
  change (last - first + 1).toNat ≤ multiplier.toNat + 1
  omega

theorem interval_list_proposal_count_bound (intervals : List Interval)
    (b modulus multiplier : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : IntervalDomain b intervals)
    (nonnegativeMultiplier : 0 ≤ multiplier) :
    proposalCount intervals multiplier modulus b ≤
      intervals.length * (multiplier.toNat + 1) := by
  induction intervals with
  | nil => simp [proposalCount]
  | cons interval rest ih =>
      have head := interval_quotient_count_le_multiplier_succ interval
        b modulus multiplier positiveB threeB
        (domain interval (by simp)) nonnegativeMultiplier
      have restDomain : IntervalDomain b rest := by
        intro item member
        exact domain item (List.mem_cons_of_mem _ member)
      have tail := ih restDomain
      simp only [proposalCount, List.length_cons, Nat.succ_mul]
      omega

theorem interval_list_adaptive_canonical_count_bound
    (intervals : List Interval) (b modulus multiplier : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : IntervalDomain b intervals)
    (nonnegativeMultiplier : 0 ≤ multiplier) :
    adaptiveProposalCount intervals (multiplier % modulus) modulus b ≤
      intervals.length * (multiplier.toNat + 1) := by
  have positiveModulus : 0 < modulus := by omega
  have residueNonnegative := Int.emod_nonneg multiplier
    (by omega : modulus ≠ 0)
  have residueLe : multiplier % modulus ≤ multiplier := by
    by_cases small : multiplier < modulus
    · rw [Int.emod_eq_of_lt nonnegativeMultiplier small]
    · have below := Int.emod_lt_of_pos multiplier positiveModulus
      omega
  have raw := interval_list_proposal_count_bound intervals b modulus
    (multiplier % modulus) positiveB threeB domain residueNonnegative
  have selected : adaptiveProposalCount intervals
      (multiplier % modulus) modulus b ≤
        intervals.length * ((multiplier % modulus).toNat + 1) :=
    Nat.le_trans (Nat.min_le_left _ _)
      (by simpa only [adaptiveProposalCount] using raw)
  have countLe : (multiplier % modulus).toNat + 1 ≤
      multiplier.toNat + 1 := by omega
  exact Nat.le_trans selected (Nat.mul_le_mul_left _ countLe)

theorem multibranch_choose_linear (oracle : Int → Bool)
    (modulus b : Int) (state : State) (fuel : Nat) (previous : Int)
    (previousEq : state.previous = some previous)
    (multi : 1 < state.intervals.length) :
    choose oracle modulus b state fuel =
      linear oracle (previous + 1) fuel := by
  unfold choose
  rw [previousEq]
  cases h : state.intervals with
  | nil => simp [h] at multi
  | cons head rest =>
      cases rest with
      | nil => simp [h] at multi
      | cons next more =>
          simp

theorem multibranch_choose_count_bound (oracle : Int → Bool)
    (modulus b : Int) (state : State) (fuel : Nat)
    (previous hit : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (previousEq : state.previous = some previous)
    (found : (choose oracle modulus b state fuel).answer = some hit)
    (multi : 1 < state.intervals.length) :
    let limit := (previous + 1 + (fuel : Int)).toNat
    proposalCount state.intervals hit modulus b ≤
      state.intervals.length * limit := by
  have previousPositive := domain.2 previous previousEq
  have linearFound :
      (linear oracle (previous + 1) fuel).answer = some hit := by
    rw [← multibranch_choose_linear oracle modulus b state fuel previous
      previousEq multi]
    exact found
  have hitBounds := linear_hit_within_fuel oracle (previous + 1)
    fuel hit linearFound
  have hitNonnegative : 0 ≤ hit := by omega
  have count := interval_list_proposal_count_bound state.intervals b modulus
    hit positiveB threeB domain.1 hitNonnegative
  have hitBound : hit.toNat + 1 ≤
      (previous + 1 + (fuel : Int)).toNat := by omega
  exact Nat.le_trans count (Nat.mul_le_mul_left _ hitBound)

theorem multibranch_choose_refinement_work_bound (oracle : Int → Bool)
    (modulus b : Int) (state : State) (fuel : Nat)
    (previous hit : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (previousEq : state.previous = some previous)
    (found : (choose oracle modulus b state fuel).answer = some hit)
    (multi : 1 < state.intervals.length) :
    let limit := state.intervals.length *
      (previous + 1 + (fuel : Int)).toNat
    (PaddingOracleHostMerge.refine state.intervals hit modulus b).length ≤
      limit ∧
    (sortMeasured (PaddingOracleHostRefine.rawRefine state.intervals
      hit modulus b)).2 ≤ limit * limit := by
  have count := multibranch_choose_count_bound oracle modulus b state fuel
    previous hit positiveB threeB domain previousEq found multi
  have stored := refine_length_le state.intervals hit modulus b
  have sorted := refine_sort_comparisons_le state.intervals hit modulus b
  have squared := Nat.mul_le_mul count count
  exact ⟨Nat.le_trans stored count, Nat.le_trans sorted squared⟩

theorem multibranch_choose_adaptive_work_bound (oracle : Int → Bool)
    (modulus b : Int) (state : State) (fuel : Nat)
    (previous hit : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (previousEq : state.previous = some previous)
    (found : (choose oracle modulus b state fuel).answer = some hit)
    (multi : 1 < state.intervals.length) :
    let limit := state.intervals.length *
      (previous + 1 + (fuel : Int)).toNat
    (PaddingAdaptiveCanonical47.adaptiveCanonicalRefine state.intervals
      hit modulus b).length ≤ limit ∧
    adaptiveSortComparisons state.intervals (hit % modulus) modulus b ≤
      limit * limit := by
  have previousPositive := domain.2 previous previousEq
  have linearFound :
      (linear oracle (previous + 1) fuel).answer = some hit := by
    rw [← multibranch_choose_linear oracle modulus b state fuel previous
      previousEq multi]
    exact found
  have bounds := linear_hit_within_fuel oracle (previous + 1)
    fuel hit linearFound
  have hitNonnegative : 0 ≤ hit := by omega
  have count := interval_list_adaptive_canonical_count_bound
    state.intervals b modulus hit positiveB threeB domain.1 hitNonnegative
  have hitBound : hit.toNat + 1 ≤
      (previous + 1 + (fuel : Int)).toNat := by omega
  have selected := Nat.le_trans count (Nat.mul_le_mul_left _ hitBound)
  have stored := adaptiveRefine_length_le state.intervals
    (hit % modulus) modulus b
  have sorted := adaptiveSort_comparisons_le state.intervals
    (hit % modulus) modulus b
  have squared := Nat.mul_le_mul selected selected
  exact ⟨Nat.le_trans stored selected, Nat.le_trans sorted squared⟩

end Cryptopals.PaddingMultiLinearWork47
