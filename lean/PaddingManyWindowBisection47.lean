import PaddingFastWindowBisection47
import PaddingSignedMultiReadout47

set_option autoImplicit false

namespace Cryptopals.PaddingManyWindowBisection47

open PaddingFastWindowReadout47 PaddingFastWindowBisection47
open PaddingMultiWindowCount47 PaddingSignedMultiReadout47

/-- Exact Euclidean-call instrument for the existing all-component count. -/
def countManyEuclidCalls (multiplier modulus lower upper : Nat) :
    List HalfOpenInterval → Nat
  | [] => 0
  | interval :: rest =>
      countBetweenEuclidCalls multiplier modulus lower upper
        interval.1 interval.2 +
        countManyEuclidCalls multiplier modulus lower upper rest

/-- Exact call instrument for the existing first-singleton component scan. -/
def scanUniqueEuclidCalls (multiplier modulus lower upper : Nat) :
    List HalfOpenInterval → Nat
  | [] => 0
  | interval :: rest =>
      countBetweenEuclidCalls multiplier modulus lower upper
        interval.1 interval.2 +
        if countBetween multiplier modulus lower upper
            interval.1 interval.2 = 1 then
          findUniqueEuclidCalls multiplier modulus lower upper
            interval.1 interval.2
        else scanUniqueEuclidCalls multiplier modulus lower upper rest

/-- The existing readout first counts every component, then scans only if
the whole union has count one. -/
def readoutManyEuclidCalls (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval) : Nat :=
  countManyEuclidCalls multiplier modulus lower upper intervals +
    if countMany multiplier modulus lower upper intervals = 1 then
      scanUniqueEuclidCalls multiplier modulus lower upper intervals
    else 0

theorem count_many_euclid_calls_le
    (bits multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval)
    (positive : 0 < modulus) (fits : modulus < 2 ^ bits) :
    countManyEuclidCalls multiplier modulus lower upper intervals ≤
      intervals.length * (4 * (2 * bits + 1)) := by
  induction intervals with
  | nil => simp [countManyEuclidCalls]
  | cons interval rest ih =>
      have head := count_between_euclid_calls_le bits multiplier modulus
        lower upper interval.1 interval.2 positive fits
      simp only [countManyEuclidCalls, List.length_cons]
      rw [Nat.succ_mul]
      omega

theorem scan_unique_euclid_calls_le
    (bits exponent multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval)
    (positive : 0 < modulus) (fits : modulus < 2 ^ bits)
    (widths : ∀ interval ∈ intervals,
      interval.1 ≤ interval.2 ∧ interval.2 - interval.1 ≤ 2 ^ exponent) :
    scanUniqueEuclidCalls multiplier modulus lower upper intervals ≤
      (intervals.length + exponent) * (4 * (2 * bits + 1)) := by
  induction intervals with
  | nil => simp [scanUniqueEuclidCalls]
  | cons interval rest ih =>
      have headWidth := widths interval (by simp)
      have tailWidths : ∀ member ∈ rest,
          member.1 ≤ member.2 ∧ member.2 - member.1 ≤ 2 ^ exponent := by
        intro member belongs
        exact widths member (List.mem_cons_of_mem _ belongs)
      have headCount := count_between_euclid_calls_le bits multiplier modulus
        lower upper interval.1 interval.2 positive fits
      by_cases singleton : countBetween multiplier modulus lower upper
          interval.1 interval.2 = 1
      · have bisection := find_unique_euclid_calls_pow_bound bits exponent
          multiplier modulus lower upper interval.1 interval.2
          positive fits headWidth.1 headWidth.2
        simp only [scanUniqueEuclidCalls, singleton, ite_true, List.length_cons]
        rw [add_mul, Nat.succ_mul]
        omega
      · have tail := ih tailWidths
        rw [add_mul] at tail
        simp only [scanUniqueEuclidCalls, singleton, ite_false, List.length_cons]
        rw [add_mul, Nat.succ_mul]
        omega

theorem readout_many_euclid_calls_le
    (bits exponent multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval)
    (positive : 0 < modulus) (fits : modulus < 2 ^ bits)
    (widths : ∀ interval ∈ intervals,
      interval.1 ≤ interval.2 ∧ interval.2 - interval.1 ≤ 2 ^ exponent) :
    readoutManyEuclidCalls multiplier modulus lower upper intervals ≤
      (2 * intervals.length + exponent) * (4 * (2 * bits + 1)) := by
  have first := count_many_euclid_calls_le bits multiplier modulus lower upper
    intervals positive fits
  by_cases singleton : countMany multiplier modulus lower upper intervals = 1
  · have second := scan_unique_euclid_calls_le bits exponent multiplier
      modulus lower upper intervals positive fits widths
    simp only [readoutManyEuclidCalls, singleton, ite_true]
    calc
      countManyEuclidCalls multiplier modulus lower upper intervals +
          scanUniqueEuclidCalls multiplier modulus lower upper intervals ≤
          intervals.length * (4 * (2 * bits + 1)) +
            (intervals.length + exponent) * (4 * (2 * bits + 1)) :=
        Nat.add_le_add first second
      _ = (2 * intervals.length + exponent) *
          (4 * (2 * bits + 1)) := by
        simp only [add_mul, two_mul]
        omega
  · simp only [readoutManyEuclidCalls, singleton, ite_false, add_zero]
    calc
      countManyEuclidCalls multiplier modulus lower upper intervals ≤
          intervals.length * (4 * (2 * bits + 1)) := first
      _ ≤ (2 * intervals.length + exponent) *
          (4 * (2 * bits + 1)) := by
        simp only [add_mul, two_mul]
        omega

def signedReadoutEuclidCalls (intervals : List PaddingIntervals.Interval)
    (multiplier modulus lower upper : Nat) : Nat :=
  readoutManyEuclidCalls multiplier modulus lower upper
    (intervals.map signedToHalfOpen)

theorem signed_readout_euclid_calls_le
    (bits exponent multiplier modulus lower upper : Nat)
    (intervals : List PaddingIntervals.Interval)
    (positive : 0 < modulus) (fits : modulus < 2 ^ bits)
    (widths : ∀ interval ∈ intervals,
      (signedToHalfOpen interval).1 ≤ (signedToHalfOpen interval).2 ∧
      (signedToHalfOpen interval).2 - (signedToHalfOpen interval).1 ≤
        2 ^ exponent) :
    signedReadoutEuclidCalls intervals multiplier modulus lower upper ≤
      (2 * intervals.length + exponent) * (4 * (2 * bits + 1)) := by
  unfold signedReadoutEuclidCalls
  have converted : ∀ interval ∈ intervals.map signedToHalfOpen,
      interval.1 ≤ interval.2 ∧ interval.2 - interval.1 ≤ 2 ^ exponent := by
    intro interval member
    obtain ⟨source, sourceMember, equal⟩ := List.mem_map.mp member
    subst interval
    exact widths source sourceMember
  simpa only [List.length_map] using
    readout_many_euclid_calls_le bits exponent multiplier modulus lower upper
      (intervals.map signedToHalfOpen) positive fits converted

end Cryptopals.PaddingManyWindowBisection47
