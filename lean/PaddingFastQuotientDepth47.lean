import PaddingFastQuotientWindow47
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingFastQuotientDepth47

open Cryptopals.PaddingFastQuotientWindow47

def findFirstWithCalls (lower upper modulus b first stop : Nat) : Nat × Nat :=
  if _empty : stop ≤ first then (first, 1)
  else if _unit : stop = first + 1 then (first, 1)
  else
    let middle := midpoint first stop
    let result :=
      if fastPairCountBetween lower upper modulus b first middle = 0 then
        findFirstWithCalls lower upper modulus b middle stop
      else
        findFirstWithCalls lower upper modulus b first middle
    (result.1, result.2 + 1)
termination_by stop - first
decreasing_by
  all_goals
    have bounds := midpoint_between first stop (by omega)
    omega

theorem midpoint_halves (first stop bound : Nat) (gap : first + 1 < stop)
    (widthBound : stop - first ≤ 2 * bound) :
    midpoint first stop - first ≤ bound ∧
      stop - midpoint first stop ≤ bound := by
  have bounds := midpoint_between first stop gap
  unfold midpoint
  omega

theorem find_first_with_calls_value (lower upper modulus b first stop : Nat) :
    (findFirstWithCalls lower upper modulus b first stop).1 =
      findFirstNonempty lower upper modulus b first stop := by
  by_cases empty : stop ≤ first
  · simp [findFirstWithCalls, findFirstNonempty, empty]
  by_cases unit : stop = first + 1
  · simp [findFirstWithCalls, findFirstNonempty, unit]
  · have gap : first + 1 < stop := by omega
    let middle := midpoint first stop
    by_cases leftZero : fastPairCountBetween lower upper modulus b first middle = 0
    · have child := find_first_with_calls_value lower upper modulus b middle stop
      dsimp only [middle] at leftZero child
      rw [findFirstWithCalls, findFirstNonempty]
      simpa only [empty, ↓reduceDIte, unit, ↓reduceDIte,
        leftZero, ↓reduceIte, Prod.fst] using child
    · have child := find_first_with_calls_value lower upper modulus b first middle
      dsimp only [middle] at leftZero child
      rw [findFirstWithCalls, findFirstNonempty]
      simpa only [empty, ↓reduceDIte, unit, ↓reduceDIte,
        leftZero, ↓reduceIte, Prod.fst] using child
termination_by stop - first
decreasing_by
  all_goals
    have bounds := midpoint_between first stop (by omega)
    omega

theorem find_first_with_calls_bound (lower upper modulus b bits first stop : Nat)
    (widthBound : stop - first ≤ 2 ^ bits) :
    (findFirstWithCalls lower upper modulus b first stop).2 ≤ bits + 1 := by
  induction bits generalizing first stop with
  | zero =>
    by_cases empty : stop ≤ first
    · simp [findFirstWithCalls, empty]
    by_cases unit : stop = first + 1
    · simp [findFirstWithCalls, unit]
    · have gap : first + 1 < stop := by omega
      simp only [pow_zero] at widthBound
      omega
  | succ bits ih =>
    by_cases empty : stop ≤ first
    · simp [findFirstWithCalls, empty]
    by_cases unit : stop = first + 1
    · simp [findFirstWithCalls, unit]
    · have gap : first + 1 < stop := by omega
      have doubleBound : stop - first ≤ 2 * (2 ^ bits) := by
        simpa [pow_succ, Nat.mul_comm] using widthBound
      let middle := midpoint first stop
      have halves := midpoint_halves first stop (2 ^ bits) gap doubleBound
      by_cases leftZero : fastPairCountBetween lower upper modulus b first middle = 0
      · have child := ih middle stop halves.2
        dsimp only [middle] at leftZero child
        rw [findFirstWithCalls]
        simp only [empty, ↓reduceDIte, unit, ↓reduceDIte,
          leftZero, ↓reduceIte]
        omega
      · have child := ih first middle halves.1
        dsimp only [middle] at leftZero child
        rw [findFirstWithCalls]
        simp only [empty, ↓reduceDIte, unit, ↓reduceDIte,
          leftZero, ↓reduceIte]
        omega

end Cryptopals.PaddingFastQuotientDepth47
