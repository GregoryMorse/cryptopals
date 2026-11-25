import PaddingMultiWindowCount47
import PaddingReadoutDepth47
import PaddingEuclidDepth47
import Lean.Elab.Tactic.Omega
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.PaddingReadoutWork47

open PaddingMultiWindowCount47 PaddingFastWindowReadout47
open PaddingFastWindowCount47
open PaddingReadoutDepth47 PaddingEuclidDepth47

/-- The two floor-sum evaluations in one prefix count, with their exact
nonzero-modulus Euclidean recursion counts. -/
def fastWindowCountWithCalls (count modulus multiplier lower upper : Nat) :
    Nat × Nat :=
  let left := fastWithCalls count modulus multiplier (modulus - lower)
  let right := fastWithCalls count modulus multiplier (modulus - (upper + 1))
  (left.1 - right.1, left.2 + right.2)

theorem fast_window_count_with_calls_value
    (count modulus multiplier lower upper : Nat) :
    (fastWindowCountWithCalls count modulus multiplier lower upper).1 =
      fastWindowCount count modulus multiplier lower upper := by
  simp [fastWindowCountWithCalls, fastWindowCount, fastWithCalls_eq]

theorem fast_window_count_with_calls_bound
    (count modulus multiplier lower upper : Nat) :
    (fastWindowCountWithCalls count modulus multiplier lower upper).2 ≤
      2 * (2 * Nat.log 2 modulus + 1) := by
  have left := fastWithCalls_log_bound count modulus multiplier (modulus - lower)
  have right := fastWithCalls_log_bound count modulus multiplier
    (modulus - (upper + 1))
  simp only [fastWindowCountWithCalls]
  omega

def countBetweenWithCalls
    (multiplier modulus lower upper first stop : Nat) : Nat × Nat :=
  let last := fastWindowCountWithCalls stop modulus multiplier lower upper
  let before := fastWindowCountWithCalls first modulus multiplier lower upper
  (last.1 - before.1, last.2 + before.2)

theorem count_between_with_calls_value
    (multiplier modulus lower upper first stop : Nat) :
    (countBetweenWithCalls multiplier modulus lower upper first stop).1 =
      countBetween multiplier modulus lower upper first stop := by
  simp [countBetweenWithCalls, countBetween,
    fast_window_count_with_calls_value]

theorem count_between_with_calls_bound
    (multiplier modulus lower upper first stop : Nat) :
    (countBetweenWithCalls multiplier modulus lower upper first stop).2 ≤
      4 * (2 * Nat.log 2 modulus + 1) := by
  have last := fast_window_count_with_calls_bound stop modulus multiplier lower upper
  have before := fast_window_count_with_calls_bound first modulus multiplier lower upper
  simp only [countBetweenWithCalls]
  omega

/-- Binary search with the exact Euclidean-call count of every interval
count it evaluates. Base cases evaluate no interval count. -/
def findUniqueWithEuclidCalls
    (multiplier modulus lower upper first stop : Nat) : Nat × Nat :=
  if _empty : stop ≤ first then (first, 0)
  else if _unit : stop = first + 1 then (first, 0)
  else
    let middle := midpoint first stop
    let counted := countBetweenWithCalls multiplier modulus lower upper first middle
    let result :=
      if counted.1 = 0 then
        findUniqueWithEuclidCalls multiplier modulus lower upper middle stop
      else
        findUniqueWithEuclidCalls multiplier modulus lower upper first middle
    (result.1, counted.2 + result.2)
termination_by stop - first
decreasing_by
  all_goals
    have middleBounds : first < midpoint first stop ∧
        midpoint first stop < stop :=
      midpoint_between first stop (by omega)
    omega

theorem find_unique_euclid_calls_bound
    (multiplier modulus lower upper bits first stop : Nat)
    (width : stop - first ≤ 2 ^ bits) :
    (findUniqueWithEuclidCalls multiplier modulus lower upper first stop).2 ≤
      4 * (2 * Nat.log 2 modulus + 1) * (bits + 1) := by
  induction bits generalizing first stop with
  | zero =>
      by_cases empty : stop ≤ first
      · simp [findUniqueWithEuclidCalls, empty]
      by_cases unit : stop = first + 1
      · simp [findUniqueWithEuclidCalls, unit]
      · have gap : first + 1 < stop := by omega
        simp only [pow_zero] at width
        omega
  | succ bits ih =>
      by_cases empty : stop ≤ first
      · simp [findUniqueWithEuclidCalls, empty]
      by_cases unit : stop = first + 1
      · simp [findUniqueWithEuclidCalls, unit]
      · have gap : first + 1 < stop := by omega
        have doubled : stop - first ≤ 2 * (2 ^ bits) := by
          simpa [pow_succ, Nat.mul_comm] using width
        let middle := midpoint first stop
        have halves := midpoint_halves first stop (2 ^ bits) gap doubled
        have head := count_between_with_calls_bound multiplier modulus
          lower upper first middle
        by_cases leftZero : countBetween multiplier modulus lower upper
            first middle = 0
        · have child := ih middle stop halves.2
          dsimp only [middle] at leftZero head child
          rw [findUniqueWithEuclidCalls]
          simp only [empty, ↓reduceDIte, unit, ↓reduceDIte,
            count_between_with_calls_value, leftZero, ↓reduceIte]
          have grow :
              4 * (2 * Nat.log 2 modulus + 1) * (Nat.succ bits + 1) =
                4 * (2 * Nat.log 2 modulus + 1) +
                  4 * (2 * Nat.log 2 modulus + 1) * (bits + 1) := by
                    simp only [Nat.succ_eq_add_one]
                    ring
          rw [grow]
          omega
        · have child := ih first middle halves.1
          dsimp only [middle] at leftZero head child
          rw [findUniqueWithEuclidCalls]
          simp only [empty, ↓reduceDIte, unit, ↓reduceDIte,
            count_between_with_calls_value, leftZero, ↓reduceIte]
          have grow :
              4 * (2 * Nat.log 2 modulus + 1) * (Nat.succ bits + 1) =
                4 * (2 * Nat.log 2 modulus + 1) +
                  4 * (2 * Nat.log 2 modulus + 1) * (bits + 1) := by
                    simp only [Nat.succ_eq_add_one]
                    ring
          rw [grow]
          omega

theorem find_unique_euclid_calls_value
    (multiplier modulus lower upper first stop : Nat) :
    (findUniqueWithEuclidCalls multiplier modulus lower upper first stop).1 =
      findUnique multiplier modulus lower upper first stop := by
  by_cases empty : stop ≤ first
  · simp [findUniqueWithEuclidCalls, findUnique, empty]
  by_cases unit : stop = first + 1
  · simp [findUniqueWithEuclidCalls, findUnique, unit]
  · have gap : first + 1 < stop := by omega
    let middle := midpoint first stop
    by_cases leftZero : countBetween multiplier modulus lower upper first middle = 0
    · have child := find_unique_euclid_calls_value multiplier modulus lower upper
        middle stop
      rw [findUniqueWithEuclidCalls, findUnique]
      simpa only [empty, ↓reduceDIte, unit, ↓reduceDIte, middle,
        count_between_with_calls_value, leftZero, ↓reduceIte, Prod.fst]
        using child
    · have child := find_unique_euclid_calls_value multiplier modulus lower upper
        first middle
      rw [findUniqueWithEuclidCalls, findUnique]
      simpa only [empty, ↓reduceDIte, unit, ↓reduceDIte, middle,
        count_between_with_calls_value, leftZero, ↓reduceIte, Prod.fst]
        using child
termination_by stop - first
decreasing_by
  all_goals
    have middleBounds : first < midpoint first stop ∧
        midpoint first stop < stop :=
      midpoint_between first stop (by omega)
    omega

/-- An exact Euclidean-call tally for the component-count fold. -/
def countManyWithEuclidCalls (multiplier modulus lower upper : Nat) :
    List HalfOpenInterval → Nat × Nat
  | [] => (0, 0)
  | interval :: rest =>
      let head := countBetweenWithCalls multiplier modulus lower upper
        interval.1 interval.2
      let tail := countManyWithEuclidCalls multiplier modulus lower upper rest
      (head.1 + tail.1, head.2 + tail.2)

theorem count_many_euclid_calls_value
    (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval) :
    (countManyWithEuclidCalls multiplier modulus lower upper intervals).1 =
      countMany multiplier modulus lower upper intervals := by
  induction intervals with
  | nil => simp [countManyWithEuclidCalls, countMany]
  | cons interval rest ih =>
      simp [countManyWithEuclidCalls, countMany,
        count_between_with_calls_value, ih]

theorem count_many_euclid_calls_bound
    (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval) :
    (countManyWithEuclidCalls multiplier modulus lower upper intervals).2 ≤
      4 * (2 * Nat.log 2 modulus + 1) * intervals.length := by
  induction intervals with
  | nil => simp [countManyWithEuclidCalls]
  | cons interval rest ih =>
      have head := count_between_with_calls_bound multiplier modulus
        lower upper interval.1 interval.2
      simp only [countManyWithEuclidCalls, List.length_cons]
      have grow :
          4 * (2 * Nat.log 2 modulus + 1) * (rest.length + 1) =
            4 * (2 * Nat.log 2 modulus + 1) +
              4 * (2 * Nat.log 2 modulus + 1) * rest.length := by ring
      rw [grow]
      omega

/-- An exact Euclidean-call tally for the first singleton component and
the binary search within it. -/
def scanUniqueWithEuclidCalls (multiplier modulus lower upper : Nat) :
    List HalfOpenInterval → Option Nat × Nat
  | [] => (none, 0)
  | interval :: rest =>
      let counted := countBetweenWithCalls multiplier modulus lower upper
        interval.1 interval.2
      if counted.1 = 1 then
        let found := findUniqueWithEuclidCalls multiplier modulus lower upper
          interval.1 interval.2
        (some found.1, counted.2 + found.2)
      else
        let found := scanUniqueWithEuclidCalls multiplier modulus lower upper rest
        (found.1, counted.2 + found.2)

theorem scan_unique_euclid_calls_value
    (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval) :
    (scanUniqueWithEuclidCalls multiplier modulus lower upper intervals).1 =
      scanUnique multiplier modulus lower upper intervals := by
  induction intervals with
  | nil => simp [scanUniqueWithEuclidCalls, scanUnique]
  | cons interval rest ih =>
      by_cases one :
          countBetween multiplier modulus lower upper interval.1 interval.2 = 1
      · simp [scanUniqueWithEuclidCalls, scanUnique, one,
          count_between_with_calls_value, find_unique_euclid_calls_value]
      · simp [scanUniqueWithEuclidCalls, scanUnique, one,
          count_between_with_calls_value, ih]

theorem scan_unique_euclid_calls_bound
    (multiplier modulus lower upper bits : Nat)
    (intervals : List HalfOpenInterval)
    (width : ∀ interval ∈ intervals, interval.2 - interval.1 ≤ 2 ^ bits) :
    (scanUniqueWithEuclidCalls multiplier modulus lower upper intervals).2 ≤
      4 * (2 * Nat.log 2 modulus + 1) *
        (intervals.length + bits + 1) := by
  induction intervals with
  | nil => simp [scanUniqueWithEuclidCalls]
  | cons interval rest ih =>
      have head := count_between_with_calls_bound multiplier modulus
        lower upper interval.1 interval.2
      have grow :
          4 * (2 * Nat.log 2 modulus + 1) *
              (rest.length + 1 + bits + 1) =
            4 * (2 * Nat.log 2 modulus + 1) +
              4 * (2 * Nat.log 2 modulus + 1) *
                (rest.length + bits + 1) := by ring
      by_cases one :
          countBetween multiplier modulus lower upper interval.1 interval.2 = 1
      · have thisWidth := width interval (by simp)
        have search := find_unique_euclid_calls_bound multiplier modulus
          lower upper bits interval.1 interval.2 thisWidth
        simp only [scanUniqueWithEuclidCalls, count_between_with_calls_value,
          one, ↓reduceIte, List.length_cons]
        rw [grow]
        have searchCap :
            4 * (2 * Nat.log 2 modulus + 1) * (bits + 1) ≤
              4 * (2 * Nat.log 2 modulus + 1) *
                (rest.length + bits + 1) :=
          Nat.mul_le_mul_left _ (by omega)
        omega
      · have restWidth : ∀ item ∈ rest, item.2 - item.1 ≤ 2 ^ bits := by
          intro item member
          exact width item (List.mem_cons_of_mem _ member)
        have tail := ih restWidth
        simp only [scanUniqueWithEuclidCalls, count_between_with_calls_value,
          one, ↓reduceIte, List.length_cons]
        rw [grow]
        omega

/-- Instrumenting the whole readout counts the exact calls made by its
four-floor-sum interval counts, including the conditional singleton scan. -/
def readoutManyWithEuclidCalls (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval) : Option Nat × Nat :=
  let counted := countManyWithEuclidCalls multiplier modulus lower upper intervals
  if counted.1 = 1 then
    let found := scanUniqueWithEuclidCalls multiplier modulus lower upper intervals
    (found.1, counted.2 + found.2)
  else (none, counted.2)

theorem readout_many_euclid_calls_value
    (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval) :
    (readoutManyWithEuclidCalls multiplier modulus lower upper intervals).1 =
      readoutMany multiplier modulus lower upper intervals := by
  by_cases one : countMany multiplier modulus lower upper intervals = 1
  · simp [readoutManyWithEuclidCalls, readoutMany, one,
      count_many_euclid_calls_value, scan_unique_euclid_calls_value]
  · simp [readoutManyWithEuclidCalls, readoutMany, one,
      count_many_euclid_calls_value]

theorem readout_many_euclid_calls_bound
    (multiplier modulus lower upper bits : Nat)
    (intervals : List HalfOpenInterval)
    (width : ∀ interval ∈ intervals, interval.2 - interval.1 ≤ 2 ^ bits) :
    (readoutManyWithEuclidCalls multiplier modulus lower upper intervals).2 ≤
      4 * (2 * Nat.log 2 modulus + 1) *
        (2 * intervals.length + bits + 1) := by
  have folded := count_many_euclid_calls_bound multiplier modulus lower upper intervals
  by_cases one : countMany multiplier modulus lower upper intervals = 1
  · have scanned := scan_unique_euclid_calls_bound multiplier modulus
      lower upper bits intervals width
    simp only [readoutManyWithEuclidCalls,
      count_many_euclid_calls_value, one, ↓reduceIte]
    have combine :
        4 * (2 * Nat.log 2 modulus + 1) *
            (2 * intervals.length + bits + 1) =
          4 * (2 * Nat.log 2 modulus + 1) * intervals.length +
            4 * (2 * Nat.log 2 modulus + 1) *
              (intervals.length + bits + 1) := by ring
    rw [combine]
    omega
  · simp only [readoutManyWithEuclidCalls,
      count_many_euclid_calls_value, one, ↓reduceIte]
    have atMost :
        4 * (2 * Nat.log 2 modulus + 1) * intervals.length ≤
          4 * (2 * Nat.log 2 modulus + 1) *
            (2 * intervals.length + bits + 1) := by
      apply Nat.mul_le_mul_left
      omega
    omega

/-- The first component is the existing component scan. The second counts
exactly its interval-count calls and the binary search's visited intervals. -/
def scanUniqueWithVisits (multiplier modulus lower upper : Nat) :
    List HalfOpenInterval → Option Nat × Nat
  | [] => (none, 0)
  | interval :: rest =>
      if countBetween multiplier modulus lower upper interval.1 interval.2 = 1 then
        let found := findUniqueWithCalls multiplier modulus lower upper
          interval.1 interval.2
        (some found.1, 1 + found.2)
      else
        let found := scanUniqueWithVisits multiplier modulus lower upper rest
        (found.1, 1 + found.2)

theorem scan_unique_with_visits_value
    (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval) :
    (scanUniqueWithVisits multiplier modulus lower upper intervals).1 =
      scanUnique multiplier modulus lower upper intervals := by
  induction intervals with
  | nil => simp [scanUniqueWithVisits, scanUnique]
  | cons interval rest ih =>
      by_cases one :
          countBetween multiplier modulus lower upper interval.1 interval.2 = 1
      · simp [scanUniqueWithVisits, scanUnique, one,
          findUniqueWithCalls_value]
      · simp [scanUniqueWithVisits, scanUnique, one, ih]

theorem scan_unique_with_visits_bound
    (multiplier modulus lower upper bits : Nat)
    (intervals : List HalfOpenInterval)
    (width : ∀ interval ∈ intervals, interval.2 - interval.1 ≤ 2 ^ bits) :
    (scanUniqueWithVisits multiplier modulus lower upper intervals).2 ≤
      intervals.length + bits + 1 := by
  induction intervals with
  | nil => simp [scanUniqueWithVisits]
  | cons interval rest ih =>
      by_cases one :
          countBetween multiplier modulus lower upper interval.1 interval.2 = 1
      · have thisWidth := width interval (by simp)
        have depth := findUniqueWithCalls_bound multiplier modulus lower upper
          bits interval.1 interval.2 thisWidth
        simp only [scanUniqueWithVisits, one, ↓reduceIte, List.length_cons]
        omega
      · have restWidth : ∀ item ∈ rest, item.2 - item.1 ≤ 2 ^ bits := by
          intro item member
          exact width item (List.mem_cons_of_mem _ member)
        have tail := ih restWidth
        simp only [scanUniqueWithVisits, one, ↓reduceIte, List.length_cons]
        omega

/-- Counts every component once, then visits only the components needed to
find a singleton and the intervals visited by its binary search. -/
def readoutManyWithVisits (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval) : Option Nat × Nat :=
  if countMany multiplier modulus lower upper intervals = 1 then
    let found := scanUniqueWithVisits multiplier modulus lower upper intervals
    (found.1, intervals.length + found.2)
  else (none, intervals.length)

theorem readout_many_with_visits_value
    (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval) :
    (readoutManyWithVisits multiplier modulus lower upper intervals).1 =
      readoutMany multiplier modulus lower upper intervals := by
  by_cases one : countMany multiplier modulus lower upper intervals = 1
  · simp [readoutManyWithVisits, readoutMany, one,
      scan_unique_with_visits_value]
  · simp [readoutManyWithVisits, readoutMany, one]

theorem readout_many_with_visits_bound
    (multiplier modulus lower upper bits : Nat)
    (intervals : List HalfOpenInterval)
    (width : ∀ interval ∈ intervals, interval.2 - interval.1 ≤ 2 ^ bits) :
    (readoutManyWithVisits multiplier modulus lower upper intervals).2 ≤
      2 * intervals.length + bits + 1 := by
  by_cases one : countMany multiplier modulus lower upper intervals = 1
  · have scan := scan_unique_with_visits_bound multiplier modulus lower upper
      bits intervals width
    simp only [readoutManyWithVisits, one, ↓reduceIte]
    omega
  · simp only [readoutManyWithVisits, one, ↓reduceIte]
    omega

/-- A single exact interval count expands to four Euclidean floor sums.
Each has at most `2*log₂(modulus)+1` nonzero-modulus calls. -/
theorem readout_euclid_envelope
    (multiplier modulus lower upper bits : Nat)
    (intervals : List HalfOpenInterval)
    (width : ∀ interval ∈ intervals, interval.2 - interval.1 ≤ 2 ^ bits) :
    4 * (2 * Nat.log 2 modulus + 1) *
        (readoutManyWithVisits multiplier modulus lower upper intervals).2 ≤
      4 * (2 * Nat.log 2 modulus + 1) *
        (2 * intervals.length + bits + 1) := by
  exact Nat.mul_le_mul_left _
    (readout_many_with_visits_bound multiplier modulus lower upper bits
      intervals width)

end Cryptopals.PaddingReadoutWork47
