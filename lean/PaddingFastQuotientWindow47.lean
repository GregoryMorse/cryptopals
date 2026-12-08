import PaddingFloorSumEuclid47
import Mathlib.Algebra.Order.BigOperators.Group.Finset

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingFastQuotientWindow47

open scoped BigOperators
open Cryptopals.PaddingFloorSumEuclid47

def quotientLow (upper modulus b quotient : Nat) : Nat :=
  (modulus * quotient + (2 * b + upper - 1)) / upper

def quotientHigh (lower modulus b quotient : Nat) : Nat :=
  (modulus * quotient + (3 * b - 1)) / lower

def quotientPairs (lower upper modulus b quotient : Nat) : Nat :=
  quotientHigh lower modulus b quotient + 1 -
    quotientLow upper modulus b quotient

/-- Every real quotient window is nonempty on the admitted prefix domain.
    Its integer count can be zero, but never needs signed truncation. -/
theorem low_le_high_succ (lower upper modulus b quotient : Nat)
    (positiveB : 0 < b) (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    quotientLow upper modulus b quotient ≤
      quotientHigh lower modulus b quotient + 1 := by
  let lowNumerator := modulus * quotient + (2 * b + upper - 1)
  let highNumerator := modulus * quotient + (3 * b - 1)
  let high := quotientHigh lower modulus b quotient
  have lowerPositive : 0 < lower := by omega
  have upperPositive : 0 < upper := by omega
  have head : modulus * quotient + 2 * b ≤ highNumerator := by
    dsimp [highNumerator]
    omega
  have highBound : highNumerator < (high + 1) * lower := by
    have divBound : highNumerator / lower < high + 1 := by
      dsimp [high, quotientHigh, highNumerator]
      omega
    exact (Nat.div_lt_iff_lt_mul lowerPositive).mp divBound
  have scaled := Nat.mul_le_mul_left (high + 1) domain.2.1
  have lowHead : lowNumerator < highNumerator + upper := by
    dsimp [lowNumerator, highNumerator]
    omega
  have lowBound : lowNumerator < (high + 2) * upper := by
    have expansion : (high + 2) * upper = (high + 1) * upper + upper := by
      calc
        _ = ((high + 1) + 1) * upper := by congr 1
        _ = _ := by rw [Nat.add_mul, one_mul]
    omega
  have divided : lowNumerator / upper < high + 2 :=
    (Nat.div_lt_iff_lt_mul upperPositive).mpr lowBound
  change lowNumerator / upper ≤ high + 1
  omega

def fastPrefixPairCount (lower upper modulus b stop : Nat) : Nat :=
  fastFloorSum stop lower modulus (3 * b - 1) + stop -
    fastFloorSum stop upper modulus (2 * b + upper - 1)

theorem fast_prefix_pair_count_correct (lower upper modulus b stop : Nat)
    (positiveB : 0 < b) (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    fastPrefixPairCount lower upper modulus b stop =
      ∑ quotient ∈ Finset.range stop,
        quotientPairs lower upper modulus b quotient := by
  have lowerPositive : 0 < lower := by omega
  have upperPositive : 0 < upper := by omega
  have pointwise (quotient : Nat) :
      quotientLow upper modulus b quotient ≤
        quotientHigh lower modulus b quotient + 1 :=
    low_le_high_succ lower upper modulus b quotient positiveB domain
  have difference := Finset.sum_tsub_distrib (Finset.range stop)
    (fun quotient _ => pointwise quotient)
  unfold fastPrefixPairCount
  rw [fastFloorSum_correct lower stop modulus (3 * b - 1) lowerPositive,
    fastFloorSum_correct upper stop modulus (2 * b + upper - 1) upperPositive]
  unfold floorSum
  have highSum :
      (∑ quotient ∈ Finset.range stop,
        (modulus * quotient + (3 * b - 1)) / lower) + stop =
      ∑ quotient ∈ Finset.range stop,
        (quotientHigh lower modulus b quotient + 1) := by
    simp [quotientHigh, Finset.sum_add_distrib]
  rw [highSum]
  simpa only [quotientPairs, quotientLow] using difference.symm

def fastPairCountBetween (lower upper modulus b first stop : Nat) : Nat :=
  fastPrefixPairCount lower upper modulus b stop -
    fastPrefixPairCount lower upper modulus b first

theorem fast_pair_count_between_correct (lower upper modulus b first stop : Nat)
    (positiveB : 0 < b) (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b)
    (ordered : first ≤ stop) :
    fastPairCountBetween lower upper modulus b first stop =
      ∑ quotient ∈ Finset.Ico first stop,
        quotientPairs lower upper modulus b quotient := by
  unfold fastPairCountBetween
  rw [fast_prefix_pair_count_correct lower upper modulus b stop positiveB domain,
    fast_prefix_pair_count_correct lower upper modulus b first positiveB domain]
  have split := Finset.sum_range_add_sum_Ico
    (fun quotient => quotientPairs lower upper modulus b quotient) ordered
  omega

theorem quotient_pairs_positive_iff (lower upper modulus b quotient : Nat)
    (positiveB : 0 < b) (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    0 < quotientPairs lower upper modulus b quotient ↔
      quotientLow upper modulus b quotient ≤
        quotientHigh lower modulus b quotient := by
  have le := low_le_high_succ lower upper modulus b quotient positiveB domain
  unfold quotientPairs
  omega

theorem positive_count_iff_nonempty_window
    (lower upper modulus b first stop : Nat)
    (positiveB : 0 < b) (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b)
    (ordered : first ≤ stop) :
    0 < fastPairCountBetween lower upper modulus b first stop ↔
      ∃ quotient, first ≤ quotient ∧ quotient < stop ∧
        quotientLow upper modulus b quotient ≤
          quotientHigh lower modulus b quotient := by
  rw [fast_pair_count_between_correct lower upper modulus b first stop
    positiveB domain ordered]
  rw [Finset.sum_pos_iff_of_nonneg (fun _ _ => Nat.zero_le _)]
  simp only [Finset.mem_Ico,
    quotient_pairs_positive_iff lower upper modulus b _ positiveB domain,
    and_assoc]

theorem fast_pair_count_split (lower upper modulus b first middle stop : Nat)
    (positiveB : 0 < b) (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b)
    (firstLe : first ≤ middle) (middleLe : middle ≤ stop) :
    fastPairCountBetween lower upper modulus b first stop =
      fastPairCountBetween lower upper modulus b first middle +
        fastPairCountBetween lower upper modulus b middle stop := by
  rw [fast_pair_count_between_correct lower upper modulus b first stop
      positiveB domain (firstLe.trans middleLe),
    fast_pair_count_between_correct lower upper modulus b first middle
      positiveB domain firstLe,
    fast_pair_count_between_correct lower upper modulus b middle stop
      positiveB domain middleLe]
  exact (Finset.sum_Ico_consecutive _ firstLe middleLe).symm

def midpoint (first stop : Nat) : Nat := first + (stop - first) / 2

theorem midpoint_between (first stop : Nat) (gap : first + 1 < stop) :
    first < midpoint first stop ∧ midpoint first stop < stop := by
  unfold midpoint
  omega

def findFirstNonempty (lower upper modulus b first stop : Nat) : Nat :=
  if _empty : stop ≤ first then first
  else if _unit : stop = first + 1 then first
  else
    let middle := midpoint first stop
    if fastPairCountBetween lower upper modulus b first middle = 0 then
      findFirstNonempty lower upper modulus b middle stop
    else
      findFirstNonempty lower upper modulus b first middle
termination_by stop - first
decreasing_by
  all_goals
    have _bounds := midpoint_between first stop (by omega)
    omega

/-- Bisection returns the first nonempty quotient window in a positive-count
    half-open range. The zero-count prefix is an executable minimality witness. -/
theorem find_first_nonempty_spec (lower upper modulus b first stop : Nat)
    (positiveB : 0 < b) (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b)
    (ordered : first ≤ stop)
    (positive : 0 < fastPairCountBetween lower upper modulus b first stop) :
    let result := findFirstNonempty lower upper modulus b first stop
    first ≤ result ∧ result < stop ∧
      quotientLow upper modulus b result ≤ quotientHigh lower modulus b result ∧
      fastPairCountBetween lower upper modulus b first result = 0 := by
  by_cases empty : stop ≤ first
  · have same : stop = first := by omega
    subst stop
    simp [fastPairCountBetween] at positive
  by_cases unit : stop = first + 1
  · obtain ⟨quotient, lowerBound, upperBound, valid⟩ :=
      (positive_count_iff_nonempty_window lower upper modulus b first stop
        positiveB domain ordered).mp positive
    have same : quotient = first := by omega
    subst quotient
    have resultEq : findFirstNonempty lower upper modulus b first stop = first := by
      rw [findFirstNonempty]
      simp [unit]
    rw [resultEq]
    exact ⟨Nat.le_refl _, by omega, valid, by simp [fastPairCountBetween]⟩
  have gap : first + 1 < stop := by omega
  let middle := midpoint first stop
  have middleBounds : first < middle ∧ middle < stop :=
    midpoint_between first stop gap
  have split := fast_pair_count_split lower upper modulus b first middle stop
    positiveB domain middleBounds.1.le middleBounds.2.le
  by_cases leftZero : fastPairCountBetween lower upper modulus b first middle = 0
  · have rightPositive : 0 < fastPairCountBetween lower upper modulus b middle stop := by
      omega
    have later := find_first_nonempty_spec lower upper modulus b middle stop
      positiveB domain middleBounds.2.le rightPositive
    have prefixSplit := fast_pair_count_split lower upper modulus b first middle
      (findFirstNonempty lower upper modulus b middle stop) positiveB domain
      middleBounds.1.le later.1
    dsimp only [middle] at leftZero later prefixSplit
    rw [findFirstNonempty]
    simp only [empty, ↓reduceDIte, unit, leftZero, ↓reduceIte]
    exact ⟨middleBounds.1.le.trans later.1, later.2.1, later.2.2.1,
      by rw [prefixSplit, leftZero, later.2.2.2]⟩
  · have leftPositive : 0 < fastPairCountBetween lower upper modulus b first middle :=
      Nat.pos_of_ne_zero leftZero
    have earlier := find_first_nonempty_spec lower upper modulus b first middle
      positiveB domain middleBounds.1.le leftPositive
    dsimp only [middle] at leftZero earlier
    rw [findFirstNonempty]
    simp only [empty, ↓reduceDIte, unit, leftZero, ↓reduceIte]
    exact ⟨earlier.1, earlier.2.1.trans middleBounds.2,
      earlier.2.2.1, earlier.2.2.2⟩
termination_by stop - first
decreasing_by
  all_goals
    have _bounds := midpoint_between first stop (by omega)
    omega

theorem find_first_nonempty_minimal (lower upper modulus b first stop : Nat)
    (positiveB : 0 < b) (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b)
    (ordered : first ≤ stop)
    (positive : 0 < fastPairCountBetween lower upper modulus b first stop) :
    ∀ quotient, first ≤ quotient →
      quotient < findFirstNonempty lower upper modulus b first stop →
      quotientHigh lower modulus b quotient <
        quotientLow upper modulus b quotient := by
  have found := find_first_nonempty_spec lower upper modulus b first stop
    positiveB domain ordered positive
  intro quotient lowerBound upperBound
  by_contra notEmpty
  have candidate : quotientLow upper modulus b quotient ≤
      quotientHigh lower modulus b quotient := by omega
  have counted := (positive_count_iff_nonempty_window lower upper modulus b
    first (findFirstNonempty lower upper modulus b first stop) positiveB domain
    found.1).mpr ⟨quotient, lowerBound, upperBound, candidate⟩
  omega

end Cryptopals.PaddingFastQuotientWindow47
