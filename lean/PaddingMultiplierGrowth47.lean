import PaddingMergedComponentBound47

set_option autoImplicit false

namespace Cryptopals.PaddingMultiplierGrowth47

open PaddingIntervals PaddingSourceController PaddingSourceSingle
open PaddingSingleWindowWork47
open PaddingFirstStepWork47 PaddingOracleSourceTrace

/-- The first quotient selected by the single-interval controller branch grows
    by at most a factor of two from the previous multiplier. -/
theorem single_first_le_twice_previous (interval : Interval)
    (modulus b previous : Int) (positiveB : 0 < b)
    (threeB : 3 * b ≤ modulus) (positivePrevious : 0 < previous)
    (inside : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧
      interval.2 < 3 * b) :
    ceilDiv (2 * (interval.2 * previous - 2 * b)) modulus ≤
      2 * previous := by
  have positiveModulus : 0 < modulus := by omega
  have upperLe : interval.2 ≤ modulus := by omega
  have product := Int.mul_le_mul_of_nonneg_right upperLe
    (by omega : 0 ≤ previous)
  apply (ceiling_division _ _ _ positiveModulus).2
  calc
    2 * (interval.2 * previous - 2 * b) ≤
        2 * (interval.2 * previous) := by omega
    _ ≤ 2 * (modulus * previous) := by omega
    _ = 2 * previous * modulus := by
      rw [mul_comm modulus previous]
      simp only [mul_assoc]

/-- A successful single-interval search has an explicit multiplier bound in
    terms of the previous multiplier and its query budget. -/
theorem single_hit_le_previous_budget (oracle : Int → Bool)
    (interval : Interval) (modulus b previous hit : Int) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (positivePrevious : 0 < previous)
    (inside : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧
      interval.2 < 3 * b)
    (found : (search oracle interval modulus b
      (ceilDiv (2 * (interval.2 * previous - 2 * b)) modulus) fuel).answer =
        some hit) :
    hit ≤ 3 * b - 1 +
      (2 * previous + 3 * b * (fuel : Int)) * modulus := by
  have positiveModulus : 0 < modulus := by omega
  let first := ceilDiv (2 * (interval.2 * previous - 2 * b)) modulus
  have nonnegativeFirst : 0 ≤ first :=
    initial_quotient_nonnegative interval previous modulus b
      positiveModulus positiveB positivePrevious inside
  have firstLe : first ≤ 2 * previous :=
    single_first_le_twice_previous interval modulus b previous positiveB
      threeB positivePrevious inside
  have window := search_found_window_budget oracle interval modulus b
    first hit fuel positiveB positiveModulus nonnegativeFirst inside found
  let quotient := first +
    ((search oracle interval modulus b first fuel).windows : Int) - 1
  have castWidth : ((3 * b).toNat : Int) = 3 * b :=
    Int.toNat_of_nonneg (by omega)
  have castProduct : (((3 * b).toNat * fuel : Nat) : Int) =
      3 * b * (fuel : Int) := by
    simp only [Nat.cast_mul, castWidth]
  have quotientNonnegative : 0 ≤ quotient := by omega
  have quotientBound : quotient ≤
      2 * previous + 3 * b * (fuel : Int) := by
    have upper := window.2.1
    change quotient < first + (((3 * b).toNat * fuel : Nat) : Int) at upper
    rw [castProduct] at upper
    omega
  have numeratorNonnegative :
      0 ≤ 3 * b - 1 + quotient * modulus := by
    have product := Int.mul_nonneg quotientNonnegative
      (by omega : 0 ≤ modulus)
    omega
  have divisionLe :
      (3 * b - 1 + quotient * modulus) / interval.1 ≤
        3 * b - 1 + quotient * modulus :=
    Int.ediv_le_self interval.1 numeratorNonnegative
  have hitLe : hit ≤ 3 * b - 1 + quotient * modulus :=
    le_trans window.2.2 divisionLe
  have productBound := Int.mul_le_mul_of_nonneg_right quotientBound
    (by omega : 0 ≤ modulus)
  omega

def choiceBound (modulus b : Int) (fuel : Nat)
    (previous : Option Int) : Int :=
  max (modulus + (fuel : Int))
    (max (previous.getD 0 + (fuel : Int))
      (3 * b - 1 +
        (2 * previous.getD 0 + 3 * b * (fuel : Int)) * modulus))

/-- The actual branch selector has a finite multiplier cap expressed in its
    current state, with no assumption on the oracle's response law. -/
theorem choose_hit_le_choiceBound (oracle : Int → Bool)
    (modulus b : Int) (state : State) (fuel : Nat) (hit : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (found : (choose oracle modulus b state fuel).answer = some hit) :
    hit ≤ choiceBound modulus b fuel state.previous := by
  have positiveModulus : 0 < modulus := by omega
  cases previous : state.previous with
  | none =>
    have firstLe : ceilDiv modulus (3 * b) ≤ modulus := by
      apply (ceiling_division _ _ _ (by omega)).2
      have bound := Int.mul_le_mul_of_nonneg_left
        (show 1 ≤ 3 * b by omega) (show 0 ≤ modulus by omega)
      simpa only [mul_one] using bound
    have linearFound :
        (linear oracle (ceilDiv modulus (3 * b)) fuel).answer = some hit := by
      simpa only [choose, previous] using found
    have within := linear_hit_within_fuel oracle
      (ceilDiv modulus (3 * b)) fuel hit linearFound
    simp only [choiceBound, Option.getD_none]
    exact le_trans (by omega : hit ≤ modulus + (fuel : Int))
      (le_max_left _ _)
  | some previousValue =>
    have positivePrevious := domain.2 previousValue previous
    cases intervals : state.intervals with
    | nil =>
      simp only [choose, previous, intervals, List.length_nil,
        Nat.not_lt_zero, ite_false] at found
      cases found
    | cons interval rest =>
      cases rest with
      | nil =>
        have inside := domain.1 interval (by simp [intervals])
        have singleFound :
            (search oracle interval modulus b
              (ceilDiv (2 * (interval.2 * previousValue - 2 * b)) modulus)
              fuel).answer = some hit := by
          simpa only [choose, previous, intervals] using found
        have bound := single_hit_le_previous_budget oracle interval modulus b
          previousValue hit fuel positiveB threeB positivePrevious inside
          singleFound
        simp only [choiceBound, Option.getD_some]
        exact le_trans bound (le_trans (le_max_right _ _)
          (le_max_right _ _))
      | cons second tail =>
        have linearFound :
            (linear oracle (previousValue + 1) fuel).answer = some hit := by
          simpa only [choose, previous, intervals,
            List.length_cons, ite_eq_left (by omega : 1 < tail.length + 1 + 1)]
            using found
        have within := linear_hit_within_fuel oracle
          (previousValue + 1) fuel hit linearFound
        simp only [choiceBound, Option.getD_some]
        exact le_trans (by omega : hit ≤ previousValue + (fuel : Int))
          (le_trans (le_max_left _ _) (le_max_right _ _))

end Cryptopals.PaddingMultiplierGrowth47
