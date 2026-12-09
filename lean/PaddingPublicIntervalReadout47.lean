import PaddingPublicCandidateReadout47
import PaddingSourceController

set_option autoImplicit false

namespace Cryptopals.PaddingPublicIntervalReadout47

open PaddingIntervals PaddingOracleHistory PaddingSourceController
open PaddingPublicCandidateReadout47 ModularArithmetic

def natIntervalValues (lower upper : Nat) : List Nat :=
  (List.range (upper + 1 - lower)).map (lower + ·)

theorem mem_nat_interval_values (lower upper value : Nat)
    (valid : lower ≤ upper) :
    value ∈ natIntervalValues lower upper ↔
      lower ≤ value ∧ value ≤ upper := by
  constructor
  · intro member
    obtain ⟨offset, inRange, equal⟩ := List.mem_map.mp member
    have bound := List.mem_range.mp inRange
    dsimp [natIntervalValues] at member
    omega
  · intro ⟨above, below⟩
    apply List.mem_map.mpr
    refine ⟨value - lower, List.mem_range.mpr (by omega), ?_⟩
    omega

def intervalValues (interval : Interval) : List Nat :=
  natIntervalValues interval.1.toNat interval.2.toNat

def intervalValuesAll (intervals : List Interval) : List Nat :=
  intervals.flatMap intervalValues

def intervalCard (interval : Interval) : Nat :=
  interval.2.toNat + 1 - interval.1.toNat

def intervalTotal (intervals : List Interval) : Nat :=
  (intervals.map intervalCard).sum

/-- The threshold can be checked from endpoints before any candidate is
    expanded. Expansion then takes output-size work. -/
theorem interval_values_length (intervals : List Interval) :
    (intervalValuesAll intervals).length = intervalTotal intervals := by
  induction intervals with
  | nil => rfl
  | cons interval rest ih =>
      simp only [intervalValuesAll, List.flatMap_cons, List.length_append,
        intervalTotal, List.map_cons, List.sum_cons]
      change (List.flatMap intervalValues rest).length =
        (List.map intervalCard rest).sum at ih
      rw [ih]
      simp [intervalValues, natIntervalValues, intervalCard]

theorem mem_interval_values (b : Int) (interval : Interval)
    (_positiveB : 0 < b)
    (domain : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧
      interval.2 < 3 * b)
    (value : Int) (nonnegative : 0 ≤ value) :
    value.toNat ∈ intervalValues interval ↔ Contains interval value := by
  have lowerNonnegative : 0 ≤ interval.1 := by omega
  have upperNonnegative : 0 ≤ interval.2 := by omega
  have lowerEq : (interval.1.toNat : Int) = interval.1 :=
    Int.toNat_of_nonneg lowerNonnegative
  have upperEq : (interval.2.toNat : Int) = interval.2 :=
    Int.toNat_of_nonneg upperNonnegative
  have valueEq : (value.toNat : Int) = value :=
    Int.toNat_of_nonneg nonnegative
  have validNat : interval.1.toNat ≤ interval.2.toNat := by omega
  change value.toNat ∈
    natIntervalValues interval.1.toNat interval.2.toNat ↔ _
  rw [mem_nat_interval_values _ _ _ validNat]
  unfold Contains
  omega

theorem mem_interval_values_all (b : Int) (intervals : List Interval)
    (positiveB : 0 < b) (domain : IntervalDomain b intervals)
    (value : Int) (nonnegative : 0 ≤ value) :
    value.toNat ∈ intervalValuesAll intervals ↔
      ContainsAny intervals value := by
  constructor
  · intro member
    obtain ⟨interval, inIntervals, inValues⟩ :=
      List.mem_flatMap.mp member
    exact ⟨interval, inIntervals,
      (mem_interval_values b interval positiveB (domain interval inIntervals)
        value nonnegative).mp inValues⟩
  · rintro ⟨interval, inIntervals, inside⟩
    exact List.mem_flatMap.mpr ⟨interval, inIntervals,
      (mem_interval_values b interval positiveB (domain interval inIntervals)
        value nonnegative).mpr inside⟩

def canonicalValues (modulus : Nat) (values : List Nat) :
    List (Fin modulus) :=
  values.filterMap (fun value =>
    if within : value < modulus then some ⟨value, within⟩ else none)

theorem canonical_values_mem (modulus value : Nat)
    (values : List Nat) (within : value < modulus)
    (member : value ∈ values) :
    (⟨value, within⟩ : Fin modulus) ∈ canonicalValues modulus values := by
  unfold canonicalValues
  apply List.mem_filterMap.mpr
  refine ⟨value, member, ?_⟩
  simp [within]

theorem canonical_values_length_le (modulus : Nat) (values : List Nat) :
    (canonicalValues modulus values).length ≤ values.length := by
  induction values with
  | nil => simp [canonicalValues]
  | cons value rest ih =>
      by_cases within : value < modulus
      · simp [canonicalValues, within] at *
        omega
      · simp [canonicalValues, within] at *
        omega

def intervalCandidateList (modulus : Nat)
    (intervals : List Interval) : List (Fin modulus) :=
  canonicalValues modulus (intervalValuesAll intervals)

theorem interval_candidate_retains (b : Int) (modulus : Nat)
    (intervals : List Interval) (actual : Fin modulus)
    (positiveB : 0 < b) (domain : IntervalDomain b intervals)
    (retained : ContainsAny intervals (actual.val : Int)) :
    actual ∈ intervalCandidateList modulus intervals := by
  have inValues : actual.val ∈ intervalValuesAll intervals := by
    simpa only [Int.toNat_natCast] using
      (mem_interval_values_all b intervals positiveB domain
        (actual.val : Int) (by omega)).mpr retained
  have member := canonical_values_mem modulus actual.val
    (intervalValuesAll intervals) actual.isLt inValues
  simpa only [intervalCandidateList] using member

theorem three_value_interval_readout (p q exponent inverseExponent : Nat)
    (b : Int) (intervals : List Interval)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (positiveB : 0 < b) (domain : IntervalDomain b intervals)
    (small : intervalTotal intervals ≤ 3)
    (actual : Fin (p * q))
    (retained : ContainsAny intervals (actual.val : Int)) :
    (checkedReadout (p * q) exponent
      (powMod actual.val exponent (p * q))
      (intervalCandidateList (p * q) intervals)).1 = some actual ∧
    (checkedReadout (p * q) exponent
      (powMod actual.val exponent (p * q))
      (intervalCandidateList (p * q) intervals)).2 ≤ 3 := by
  have member := interval_candidate_retains b (p * q) intervals actual
    positiveB domain retained
  have lengthBound := canonical_values_length_le (p * q)
    (intervalValuesAll intervals)
  have atMostThree : (intervalCandidateList (p * q) intervals).length ≤ 3 := by
    change (canonicalValues (p * q) (intervalValuesAll intervals)).length ≤ 3
    have expanded := interval_values_length intervals
    omega
  exact three_candidate_readout p q exponent inverseExponent hp hq different
    exponentPositive inversePositive key actual
    (intervalCandidateList (p * q) intervals) member atMostThree

end Cryptopals.PaddingPublicIntervalReadout47
