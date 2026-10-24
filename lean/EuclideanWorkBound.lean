import SubgroupArithmetic57
import Mathlib.Data.Nat.Size
import Mathlib.Tactic.Linarith

set_option autoImplicit false

/-! Quantitative bounds for the actual handwritten Euclidean recurrence.
The cost is an explicit elementary bit model: one loop check/assignment
unit plus squared combined operand bit lengths for each remainder. -/
namespace Cryptopals.EuclideanWorkBound

def counted (left right : Nat) : Nat × Nat :=
  if zero : right = 0 then (left, 0)
  else
    let tail := counted right (left % right)
    (tail.1, tail.2 + 1)
termination_by right
decreasing_by exact Nat.mod_lt _ (Nat.pos_of_ne_zero zero)

def steps (left right : Nat) : Nat := (counted left right).2

def divisionCharge (left right : Nat) : Nat := (left.size + right.size + 1) ^ 2

def cost (left right : Nat) : Nat :=
  if zero : right = 0 then 1
  else divisionCharge left right + 1 + cost right (left % right)
termination_by right
decreasing_by exact Nat.mod_lt _ (Nat.pos_of_ne_zero zero)

theorem counted_value (left right : Nat) : (counted left right).1 = SubgroupArithmetic57.gcdLoop left right := by
  induction right using Nat.strong_induction_on generalizing left with
  | h right ih =>
    rw [counted, SubgroupArithmetic57.gcdLoop]
    split
    · rfl
    · rename_i nonzero
      exact ih (left % right) (Nat.mod_lt _ (Nat.pos_of_ne_zero nonzero)) right

theorem counted_correct (left right : Nat) : (counted left right).1 = Nat.gcd left right := by
  rw [counted_value, SubgroupArithmetic57.gcd_loop_correct]

theorem steps_zero (left : Nat) : steps left 0 = 0 := by
  rw [steps, counted]
  simp

theorem steps_next (left right : Nat) (nonzero : right ≠ 0) :
    steps left right = steps right (left % right) + 1 := by
  unfold steps
  rw [counted]
  simp only [dite_eq_right nonzero]

theorem two_step_halving (left right : Nat) (positive : 0 < right) (nonzero : left % right ≠ 0) :
    2 * (right % (left % right)) < right := by
  have smaller : left % right < right := Nat.mod_lt left positive
  have remainderPositive : 0 < left % right := Nat.pos_of_ne_zero nonzero
  by_cases firstSmall : 2 * (left % right) ≤ right
  · have secondSmall := Nat.mod_lt right remainderPositive
    omega
  · have reduced : right % (left % right) = right - left % right := by
      rw [Nat.mod_eq_sub_mod (Nat.le_of_lt smaller), Nat.mod_eq_of_lt (by omega)]
    rw [reduced]
    omega

theorem two_step_count (left right : Nat) (rightNonzero : right ≠ 0) (remainderNonzero : left % right ≠ 0) :
    steps left right = steps (left % right) (right % (left % right)) + 2 := by
  rw [steps_next left right rightNonzero, steps_next right (left % right) remainderNonzero]

theorem steps_binary_bound (left right bits : Nat) (bounded : right < 2 ^ bits) :
    steps left right ≤ 2 * bits + 1 := by
  induction bits generalizing left right with
  | zero =>
    have zero : right = 0 := by simpa using bounded
    subst right
    simp only [steps_zero]
    omega
  | succ bits ih =>
    by_cases zero : right = 0
    · subst right; simp only [steps_zero]; omega
    · by_cases remainderZero : left % right = 0
      · rw [steps_next left right zero, remainderZero, steps_zero]
        omega
      · have halved := two_step_halving left right (Nat.pos_of_ne_zero zero) remainderZero
        have nextBound : right % (left % right) < 2 ^ bits := by
          rw [pow_succ] at bounded
          omega
        have next := ih (left % right) (right % (left % right)) nextBound
        rw [two_step_count left right zero remainderZero]
        omega

theorem division_charge_bound (left right bits : Nat) (leftBound : left < 2 ^ bits) (rightBound : right < 2 ^ bits) :
    divisionCharge left right ≤ (2 * bits + 1) ^ 2 := by
  have leftSize := Nat.size_le.mpr leftBound
  have rightSize := Nat.size_le.mpr rightBound
  unfold divisionCharge
  nlinarith

theorem cost_by_steps (left right bits : Nat) (leftBound : left < 2 ^ bits) (rightBound : right < 2 ^ bits) :
    cost left right ≤ (steps left right + 1) * ((2 * bits + 1) ^ 2 + 1) := by
  induction right using Nat.strong_induction_on generalizing left with
  | h right ih =>
    by_cases zero : right = 0
    · subst right
      rw [cost, steps_zero]
      simp
    · have remainderBound : left % right < 2 ^ bits :=
        lt_trans (Nat.mod_lt _ (Nat.pos_of_ne_zero zero)) rightBound
      have tail := ih (left % right) (Nat.mod_lt _ (Nat.pos_of_ne_zero zero)) right rightBound remainderBound
      have charge := division_charge_bound left right bits leftBound rightBound
      rw [cost, dite_eq_right zero, steps_next left right zero]
      nlinarith

theorem cost_binary_bound (left right bits : Nat) (leftBound : left < 2 ^ bits) (rightBound : right < 2 ^ bits) :
    cost left right ≤ (2 * bits + 3) ^ 3 := by
  have bySteps := cost_by_steps left right bits leftBound rightBound
  have stepBound := steps_binary_bound left right bits rightBound
  have multiplied := Nat.mul_le_mul_right ((2 * bits + 1) ^ 2 + 1) (show steps left right + 1 ≤ 2 * bits + 2 by omega)
  nlinarith

end Cryptopals.EuclideanWorkBound
