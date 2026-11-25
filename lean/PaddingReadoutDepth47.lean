import PaddingFastWindowReadout47
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingReadoutDepth47

open PaddingFastWindowReadout47

/-- The executable readout with an exact count of visited intervals. -/
def findUniqueWithCalls
    (multiplier modulus lower upper first stop : Nat) : Nat × Nat :=
  if _empty : stop ≤ first then (first, 1)
  else if _unit : stop = first + 1 then (first, 1)
  else
    let middle := midpoint first stop
    let result :=
      if countBetween multiplier modulus lower upper first middle = 0 then
        findUniqueWithCalls multiplier modulus lower upper middle stop
      else
        findUniqueWithCalls multiplier modulus lower upper first middle
    (result.1, result.2 + 1)
termination_by stop - first
decreasing_by
  all_goals
    have middleBounds : first < midpoint first stop ∧
        midpoint first stop < stop :=
      midpoint_between first stop (by omega)
    omega

theorem midpoint_halves
    (first stop bound : Nat) (gap : first + 1 < stop)
    (widthBound : stop - first ≤ 2 * bound) :
    midpoint first stop - first ≤ bound ∧
      stop - midpoint first stop ≤ bound := by
  have middleBounds := midpoint_between first stop gap
  unfold midpoint
  omega

theorem findUniqueWithCalls_value
    (multiplier modulus lower upper first stop : Nat) :
    (findUniqueWithCalls multiplier modulus lower upper first stop).1 =
      findUnique multiplier modulus lower upper first stop := by
  by_cases empty : stop ≤ first
  · simp [findUniqueWithCalls, findUnique, empty]
  by_cases unit : stop = first + 1
  · simp [findUniqueWithCalls, findUnique, unit]
  · have gap : first + 1 < stop := by omega
    let middle := midpoint first stop
    by_cases leftZero : countBetween multiplier modulus lower upper first middle = 0
    · have childResult := findUniqueWithCalls_value multiplier modulus lower upper middle stop
      dsimp only [middle] at leftZero childResult
      rw [findUniqueWithCalls, findUnique]
      simpa only [empty, ↓reduceDIte, unit, ↓reduceDIte,
        leftZero, ↓reduceIte, Prod.fst] using childResult
    · have childResult := findUniqueWithCalls_value multiplier modulus lower upper first middle
      dsimp only [middle] at leftZero childResult
      rw [findUniqueWithCalls, findUnique]
      simpa only [empty, ↓reduceDIte, unit, ↓reduceDIte,
        leftZero, ↓reduceIte, Prod.fst] using childResult
termination_by stop - first
decreasing_by
  all_goals
    have middleBounds : first < midpoint first stop ∧
        midpoint first stop < stop :=
      midpoint_between first stop (by omega)
    omega

theorem findUniqueWithCalls_bound
    (multiplier modulus lower upper bits first stop : Nat)
    (widthBound : stop - first ≤ 2 ^ bits) :
    (findUniqueWithCalls multiplier modulus lower upper first stop).2 ≤ bits + 1 := by
  induction bits generalizing first stop with
  | zero =>
    by_cases empty : stop ≤ first
    · simp [findUniqueWithCalls, empty]
    by_cases unit : stop = first + 1
    · simp [findUniqueWithCalls, unit]
    · have gap : first + 1 < stop := by omega
      simp only [pow_zero] at widthBound
      omega
  | succ bits ih =>
    by_cases empty : stop ≤ first
    · simp [findUniqueWithCalls, empty]
    by_cases unit : stop = first + 1
    · simp [findUniqueWithCalls, unit]
    · have gap : first + 1 < stop := by omega
      have doubleBound : stop - first ≤ 2 * (2 ^ bits) := by
        simpa [pow_succ, Nat.mul_comm] using widthBound
      let middle := midpoint first stop
      have halves := midpoint_halves first stop (2 ^ bits) gap doubleBound
      by_cases leftZero : countBetween multiplier modulus lower upper first middle = 0
      · have childResult := ih middle stop halves.2
        dsimp only [middle] at leftZero childResult
        rw [findUniqueWithCalls]
        simp only [empty, ↓reduceDIte, unit, ↓reduceDIte,
          leftZero, ↓reduceIte]
        omega
      · have childResult := ih first middle halves.1
        dsimp only [middle] at leftZero childResult
        rw [findUniqueWithCalls]
        simp only [empty, ↓reduceDIte, unit, ↓reduceDIte,
          leftZero, ↓reduceIte]
        omega

end Cryptopals.PaddingReadoutDepth47
