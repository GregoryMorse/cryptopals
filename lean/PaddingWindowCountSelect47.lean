import PaddingWindowFloorCount47

set_option autoImplicit false

namespace Cryptopals.PaddingWindowCountSelect47

open PaddingWindowFloorCount47

abbrev InWindow (message multiplier modulus lower upper : Nat) : Prop :=
  lower ≤ (multiplier * message) % modulus ∧
    (multiplier * message) % modulus < upper

/-- Splitting a candidate interval partitions its exact modular-window hit
count, without inspecting quotient positions. -/
theorem window_hits_split (start left right multiplier modulus lower upper : Nat) :
    windowHits start (left + right) multiplier modulus lower upper =
      windowHits start left multiplier modulus lower upper +
        windowHits (start + left) right multiplier modulus lower upper := by
  unfold windowHits
  rw [Finset.sum_range_add]
  congr 1
  apply Finset.sum_congr rfl
  intro offset _
  simp only [Nat.add_assoc]

theorem window_hits_one (start multiplier modulus lower upper : Nat) :
    windowHits start 1 multiplier modulus lower upper =
      if InWindow start multiplier modulus lower upper then 1 else 0 := by
  classical
  simp [windowHits, InWindow, Finset.filter_singleton]
  split_ifs <;> simp_all

/-- Query the exact window count in the left half, then descend into the
nonempty half. Its recursive argument strictly shrinks for every nontrivial
interval. A fast implementation of the count query remains open. -/
def selectOne (start length multiplier modulus lower upper : Nat) : Option Nat :=
  if length = 0 then none
  else if length = 1 then
    if windowHits start length multiplier modulus lower upper = 1 then
      some start else none
  else
    let left := length / 2
    if 0 < windowHits start left multiplier modulus lower upper then
      selectOne start left multiplier modulus lower upper
    else
      selectOne (start + left) (length - left) multiplier modulus lower upper
termination_by length
decreasing_by
  all_goals
    simp_wf
    have halfPositive : 0 < length / 2 :=
      Nat.div_pos (by omega : 2 ≤ length) (by decide)
    omega

/-- A unique hit is found with exact counts on successively smaller candidate
intervals. The current count definition still enumerates candidates. -/
theorem select_one_of_unique (start length multiplier modulus lower upper : Nat)
    (unique : windowHits start length multiplier modulus lower upper = 1) :
    ∃ answer, selectOne start length multiplier modulus lower upper = some answer ∧
      start ≤ answer ∧ answer < start + length ∧
        InWindow answer multiplier modulus lower upper := by
  induction length using Nat.strong_induction_on generalizing start with
  | h length ih =>
      have positive : 0 < length := by
        by_contra notPositive
        have zero : length = 0 := by omega
        simp [zero, windowHits] at unique
      by_cases singleton : length = 1
      · subst length
        have hit : InWindow start multiplier modulus lower upper := by
          have one := window_hits_one start multiplier modulus lower upper
          rw [one] at unique
          by_cases hits : InWindow start multiplier modulus lower upper
          · exact hits
          · simp [hits] at unique
        refine ⟨start, ?_, by omega, by omega, hit⟩
        simp [selectOne, unique]
      · let left := length / 2
        have leftPositive : 0 < left := by omega
        have leftSmaller : left < length := by omega
        have rightSmaller : length - left < length := by omega
        have decomposition : left + (length - left) = length := by omega
        have split := window_hits_split start left (length - left)
          multiplier modulus lower upper
        rw [decomposition, unique] at split
        by_cases leftHit : 0 < windowHits start left multiplier modulus lower upper
        · have leftUnique : windowHits start left multiplier modulus lower upper = 1 :=
            by omega
          obtain ⟨answer, selected, low, high, hit⟩ :=
            ih left leftSmaller start leftUnique
          refine ⟨answer, ?_, low, by omega, hit⟩
          rw [selectOne.eq_1]
          have nonzero : length ≠ 0 := by omega
          have chooseLeft : 0 < windowHits start (length / 2) multiplier
              modulus lower upper := leftHit
          simpa only [nonzero, singleton, chooseLeft, ite_false, ite_true] using
            selected
        · have rightUnique :
              windowHits (start + left) (length - left) multiplier modulus
                lower upper = 1 := by omega
          obtain ⟨answer, selected, low, high, hit⟩ :=
            ih (length - left) rightSmaller (start + left) rightUnique
          refine ⟨answer, ?_, by omega, by omega, hit⟩
          rw [selectOne.eq_1]
          have nonzero : length ≠ 0 := by omega
          have chooseRight : ¬ 0 < windowHits start (length / 2) multiplier
              modulus lower upper := leftHit
          simpa only [nonzero, singleton, chooseRight, ite_false] using selected

/-- Count the number of exact interval-count evaluations along the selected
branch. No other branch is evaluated. -/
def selectCost (start length multiplier modulus lower upper : Nat) : Nat :=
  if length = 0 then 0
  else if length = 1 then 1
  else
    let left := length / 2
    1 + if 0 < windowHits start left multiplier modulus lower upper then
      selectCost start left multiplier modulus lower upper
    else
      selectCost (start + left) (length - left) multiplier modulus lower upper
termination_by length
decreasing_by
  all_goals
    simp_wf
    have halfPositive : 0 < length / 2 :=
      Nat.div_pos (by omega : 2 ≤ length) (by decide)
    omega

/-- At most one count query per halving level, plus the singleton check. -/
theorem select_cost_pow_bound (exponent start length multiplier modulus lower upper : Nat)
    (withinPower : length ≤ 2 ^ exponent) :
    selectCost start length multiplier modulus lower upper ≤ exponent + 1 := by
  induction exponent generalizing start length with
  | zero =>
      have small : length ≤ 1 := by simpa using withinPower
      by_cases empty : length = 0
      · simp [selectCost, empty]
      · have singleton : length = 1 := by omega
        simp [selectCost, singleton]
  | succ exponent ih =>
      by_cases empty : length = 0
      · simp [selectCost, empty]
      by_cases singleton : length = 1
      · simp [selectCost, singleton]
      let left := length / 2
      have halfPositive : 0 < left :=
        Nat.div_pos (by omega : 2 ≤ length) (by decide)
      have powerStep : 2 ^ (exponent + 1) = 2 * 2 ^ exponent := by
        rw [pow_succ]
        ac_rfl
      have leftWithin : left ≤ 2 ^ exponent := by
        rw [powerStep] at withinPower
        omega
      have rightWithin : length - left ≤ 2 ^ exponent := by
        rw [powerStep] at withinPower
        omega
      by_cases leftHit : 0 < windowHits start left multiplier modulus lower upper
      · have tail := ih start left leftWithin
        have tail' : selectCost start (length / 2) multiplier modulus
            lower upper ≤ exponent + 1 := by simpa only [left] using tail
        rw [selectCost.eq_1]
        have chooseLeft : 0 < windowHits start (length / 2) multiplier
            modulus lower upper := leftHit
        simp only [empty, singleton, chooseLeft, ite_false, ite_true]
        omega
      · have tail := ih (start + left) (length - left) rightWithin
        have tail' : selectCost (start + length / 2) (length - length / 2)
            multiplier modulus lower upper ≤ exponent + 1 := by
          simpa only [left] using tail
        rw [selectCost.eq_1]
        have chooseRight : ¬ 0 < windowHits start (length / 2) multiplier
            modulus lower upper := leftHit
        simp only [empty, singleton, chooseRight, ite_false]
        omega

end Cryptopals.PaddingWindowCountSelect47
