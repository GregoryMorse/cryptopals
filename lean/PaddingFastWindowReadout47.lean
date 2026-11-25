import PaddingFastWindowCount47
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingFastWindowReadout47

open PaddingFastWindowCount47

theorem window_partition (multiplier modulus lower upper first middle stop : Nat)
    (leftBound : first ≤ middle) (rightBound : middle ≤ stop) :
    windowHitsBetween multiplier modulus lower upper first stop =
      windowHitsBetween multiplier modulus lower upper first middle ∪
        windowHitsBetween multiplier modulus lower upper middle stop := by
  apply Finset.ext
  intro candidate
  simp only [Finset.mem_union, window_hits_between_mem]
  omega

theorem window_partition_disjoint
    (multiplier modulus lower upper first middle stop : Nat) :
    Disjoint
      (windowHitsBetween multiplier modulus lower upper first middle)
      (windowHitsBetween multiplier modulus lower upper middle stop) := by
  apply Finset.disjoint_left.mpr
  intro candidate leftMember rightMember
  have leftBounds := (window_hits_between_mem
    multiplier modulus lower upper first middle candidate).mp leftMember
  have rightBounds := (window_hits_between_mem
    multiplier modulus lower upper middle stop candidate).mp rightMember
  omega

theorem window_partition_count
    (multiplier modulus lower upper first middle stop : Nat)
    (leftBound : first ≤ middle) (rightBound : middle ≤ stop) :
    (windowHitsBetween multiplier modulus lower upper first stop).card =
      (windowHitsBetween multiplier modulus lower upper first middle).card +
        (windowHitsBetween multiplier modulus lower upper middle stop).card := by
  rw [window_partition multiplier modulus lower upper first middle stop
    leftBound rightBound]
  exact Finset.card_union_of_disjoint
    (window_partition_disjoint multiplier modulus lower upper first middle stop)

def midpoint (first stop : Nat) : Nat :=
  first + (stop - first) / 2

theorem midpoint_between (first stop : Nat) (notUnit : first + 1 < stop) :
    first < midpoint first stop ∧ midpoint first stop < stop := by
  unfold midpoint
  omega

def countBetween (multiplier modulus lower upper first stop : Nat) : Nat :=
  fastWindowCount stop modulus multiplier lower upper -
    fastWindowCount first modulus multiplier lower upper

/-- Use exact interval counts to bisect toward the unique candidate. The
caller checks that the complete interval contains exactly one hit. -/
def findUnique (multiplier modulus lower upper first stop : Nat) : Nat :=
  if _empty : stop ≤ first then first
  else if _unit : stop = first + 1 then first
  else
    let middle := midpoint first stop
    if countBetween multiplier modulus lower upper first middle = 0 then
      findUnique multiplier modulus lower upper middle stop
    else
      findUnique multiplier modulus lower upper first middle
termination_by stop - first
decreasing_by
  all_goals
    have middleBounds : first < midpoint first stop ∧
        midpoint first stop < stop :=
      midpoint_between first stop (by omega)
    omega

theorem countBetween_eq_card (multiplier modulus lower upper first stop : Nat)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus) (intervalOrdered : first ≤ stop) :
    countBetween multiplier modulus lower upper first stop =
      (windowHitsBetween multiplier modulus lower upper first stop).card :=
  fast_window_interval_correct multiplier modulus lower upper first stop
    positive windowOrdered upperBound intervalOrdered

/-- With exactly one hit, binary bisection returns that hit. -/
theorem findUnique_mem (multiplier modulus lower upper first stop : Nat)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus)
    (one : (windowHitsBetween multiplier modulus lower upper first stop).card = 1) :
    findUnique multiplier modulus lower upper first stop ∈
      windowHitsBetween multiplier modulus lower upper first stop := by
  by_cases empty : stop ≤ first
  · have nonempty :
        (windowHitsBetween multiplier modulus lower upper first stop).Nonempty :=
      Finset.card_pos.mp (by omega)
    obtain ⟨candidate, member⟩ := nonempty
    have bounds := (window_hits_between_mem multiplier modulus lower upper
      first stop candidate).mp member
    omega
  by_cases unit : stop = first + 1
  · have nonempty :
        (windowHitsBetween multiplier modulus lower upper first stop).Nonempty :=
      Finset.card_pos.mp (by omega)
    obtain ⟨candidate, member⟩ := nonempty
    have bounds := (window_hits_between_mem multiplier modulus lower upper
      first stop candidate).mp member
    have same : candidate = first := by omega
    subst candidate
    simpa [findUnique, empty, unit] using member
  · have gap : first + 1 < stop := by omega
    let middle := midpoint first stop
    have middleBounds : first < middle ∧ middle < stop :=
      midpoint_between first stop gap
    have split := window_partition_count multiplier modulus lower upper
      first middle stop middleBounds.1.le middleBounds.2.le
    have leftCount := countBetween_eq_card multiplier modulus lower upper
      first middle positive windowOrdered upperBound middleBounds.1.le
    by_cases leftZero : countBetween multiplier modulus lower upper first middle = 0
    · have rightOne :
          (windowHitsBetween multiplier modulus lower upper middle stop).card = 1 := by
        rw [leftCount] at leftZero
        omega
      have found := findUnique_mem multiplier modulus lower upper middle stop
        positive windowOrdered upperBound rightOne
      have inWhole :
          findUnique multiplier modulus lower upper middle stop ∈
            windowHitsBetween multiplier modulus lower upper first stop := by
        rw [window_partition multiplier modulus lower upper first middle stop
          middleBounds.1.le middleBounds.2.le]
        exact Finset.mem_union_right _ found
      dsimp only [middle] at leftZero inWhole
      rw [findUnique]
      simpa only [empty, ↓reduceDIte, unit, ↓reduceDIte,
        leftZero, ↓reduceIte] using inWhole
    · have leftOne :
          (windowHitsBetween multiplier modulus lower upper first middle).card = 1 := by
        rw [leftCount] at leftZero
        omega
      have found := findUnique_mem multiplier modulus lower upper first middle
        positive windowOrdered upperBound leftOne
      have inWhole :
          findUnique multiplier modulus lower upper first middle ∈
            windowHitsBetween multiplier modulus lower upper first stop := by
        rw [window_partition multiplier modulus lower upper first middle stop
          middleBounds.1.le middleBounds.2.le]
        exact Finset.mem_union_left _ found
      dsimp only [middle] at leftZero inWhole
      rw [findUnique]
      simpa only [empty, ↓reduceDIte, unit, ↓reduceDIte,
        leftZero, ↓reduceIte] using inWhole
termination_by stop - first
decreasing_by
  all_goals
    have _middleBounds : first < midpoint first stop ∧
        midpoint first stop < stop := midpoint_between first stop (by omega)
    omega

def readoutUnique (multiplier modulus lower upper first stop : Nat) : Option Nat :=
  if first ≤ stop then
    if countBetween multiplier modulus lower upper first stop = 1 then
      some (findUnique multiplier modulus lower upper first stop)
    else none
  else none

theorem readout_sound (multiplier modulus lower upper first stop candidate : Nat)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus)
    (returned : readoutUnique multiplier modulus lower upper first stop =
      some candidate) :
    candidate ∈ windowHitsBetween multiplier modulus lower upper first stop ∧
      (windowHitsBetween multiplier modulus lower upper first stop).card = 1 := by
  by_cases ordered : first ≤ stop
  · by_cases oneCount : countBetween multiplier modulus lower upper first stop = 1
    · have same : findUnique multiplier modulus lower upper first stop =
          candidate := by
        simpa [readoutUnique, ordered, oneCount] using returned
      have cardinal :
          (windowHitsBetween multiplier modulus lower upper first stop).card = 1 := by
        rw [← countBetween_eq_card multiplier modulus lower upper first stop
          positive windowOrdered upperBound ordered]
        exact oneCount
      subst candidate
      exact ⟨findUnique_mem multiplier modulus lower upper first stop
        positive windowOrdered upperBound cardinal, cardinal⟩
    · simp [readoutUnique, ordered, oneCount] at returned
  · simp [readoutUnique, ordered] at returned

theorem readout_complete (multiplier modulus lower upper first stop : Nat)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus)
    (one : (windowHitsBetween multiplier modulus lower upper first stop).card = 1) :
    ∃ candidate,
      readoutUnique multiplier modulus lower upper first stop = some candidate ∧
        windowHitsBetween multiplier modulus lower upper first stop = {candidate} := by
  have nonempty :
      (windowHitsBetween multiplier modulus lower upper first stop).Nonempty :=
    Finset.card_pos.mp (by omega)
  obtain ⟨witness, member⟩ := nonempty
  have bounds := (window_hits_between_mem multiplier modulus lower upper
    first stop witness).mp member
  have ordered : first ≤ stop := by omega
  have oneCount : countBetween multiplier modulus lower upper first stop = 1 := by
    rw [countBetween_eq_card multiplier modulus lower upper first stop
      positive windowOrdered upperBound ordered]
    exact one
  obtain ⟨candidate, singleton⟩ := Finset.card_eq_one.mp one
  have found := findUnique_mem multiplier modulus lower upper first stop
    positive windowOrdered upperBound one
  have same : findUnique multiplier modulus lower upper first stop = candidate := by
    rw [singleton] at found
    simpa using found
  refine ⟨candidate, ?_, singleton⟩
  simp [readoutUnique, ordered, oneCount, same]

end Cryptopals.PaddingFastWindowReadout47
