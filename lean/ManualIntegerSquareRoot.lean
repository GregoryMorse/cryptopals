import Mathlib.Data.Nat.Sqrt
import Mathlib.Tactic.Linarith

set_option autoImplicit false

/-! The shared manual Newton loop, including its integer rounding and stop
condition. The program definition calls neither `Nat.sqrt` nor a root oracle. -/
namespace Cryptopals.ManualIntegerSquareRoot

def iterate (value estimate : Nat) : Nat × Nat :=
  let next := (estimate + value / estimate) / 2
  if next < estimate then
    let later := iterate value next
    (later.1, later.2 + 1)
  else (estimate, 1)
termination_by estimate

theorem integer_amgm (left right : Nat) :
    4 * left * right ≤ (left + right) * (left + right) := by
  have integer : (4 : Int) * left * right ≤ ((left : Int) + right) * ((left : Int) + right) := by
    nlinarith [sq_nonneg ((left : Int) - right)]
  exact_mod_cast integer

theorem next_upper (value estimate : Nat) (positive : 0 < estimate) :
    value < ((estimate + value / estimate) / 2 + 1) *
      ((estimate + value / estimate) / 2 + 1) := by
  have divisorBound : value < estimate * (value / estimate + 1) := by
    have remainder := Nat.mod_lt value positive
    have division := Nat.mod_add_div value estimate
    nlinarith
  have rounded : estimate + value / estimate + 1 ≤ 2 * ((estimate + value / estimate) / 2 + 1) := by omega
  have squares := Nat.mul_self_le_mul_self rounded
  have amgm := integer_amgm estimate (value / estimate + 1)
  nlinarith

theorem iterate_lower (value estimate : Nat) :
    (iterate value estimate).1 * (iterate value estimate).1 ≤ value := by
  induction estimate using Nat.strong_induction_on with
  | h estimate ih =>
      rw [iterate]
      split_ifs with decreased
      · exact ih _ decreased
      · change estimate * estimate ≤ value
        apply Nat.mul_le_of_le_div
        omega

theorem iterate_upper (value estimate : Nat)
    (upper : value < (estimate + 1) * (estimate + 1)) :
    value < ((iterate value estimate).1 + 1) * ((iterate value estimate).1 + 1) := by
  revert upper
  induction estimate using Nat.strong_induction_on with
  | h estimate ih =>
      intro upper
      rw [iterate]
      split_ifs with decreased
      · exact ih _ decreased (next_upper value estimate (Nat.zero_lt_of_lt decreased))
      · exact upper

theorem iterate_exact (value estimate : Nat)
    (upper : value < (estimate + 1) * (estimate + 1)) :
    (iterate value estimate).1 = Nat.sqrt value :=
  Nat.eq_sqrt.mpr ⟨iterate_lower value estimate, iterate_upper value estimate upper⟩

theorem positive_estimate (value estimate : Nat) (positive : 0 < value)
    (upper : value < (estimate + 1) * (estimate + 1)) : 0 < estimate := by
  by_contra zero
  have same : estimate = 0 := by omega
  simp only [same, Nat.zero_add, Nat.one_mul] at upper
  omega

theorem iterate_cost_le (value estimate : Nat) : (iterate value estimate).2 ≤ estimate + 1 := by
  induction estimate using Nat.strong_induction_on with
  | h estimate ih =>
      rw [iterate]
      split_ifs with decreased
      · have later := ih _ decreased
        change (iterate value ((estimate + value / estimate) / 2)).2 + 1 ≤ _
        omega
      · omega

def manual (value : Nat) : Nat × Nat := if value < 2 then (value, 0) else iterate value value

theorem manual_exact (value : Nat) : (manual value).1 = Nat.sqrt value := by
  by_cases small : value < 2
  · rcases (by omega : value = 0 ∨ value = 1) with rfl | rfl <;> rfl
  · rw [manual, ite_eq_right small]
    exact iterate_exact value value (by nlinarith)

theorem manual_root_bounds (value : Nat) :
    (manual value).1 * (manual value).1 ≤ value ∧
      value < ((manual value).1 + 1) * ((manual value).1 + 1) := by
  rw [manual_exact]
  exact ⟨Nat.sqrt_le value, Nat.lt_succ_sqrt value⟩

theorem manual_cost_le (value : Nat) : (manual value).2 ≤ value + 1 := by
  by_cases small : value < 2
  · simp only [manual, ite_eq_left small]
    omega
  · rw [manual, ite_eq_right small]
    exact iterate_cost_le value value

theorem logarithm_monotone (left right : Nat) (bounded : left ≤ right) :
    Nat.log2 left ≤ Nat.log2 right := by
  by_cases zero : left = 0
  · simp only [zero, Nat.log2_zero]
    exact Nat.zero_le _
  · have rightNonzero : right ≠ 0 := by omega
    exact (Nat.le_log2 rightNonzero).mpr ((Nat.log2_self_le zero).trans bounded)

theorem root_is_stopping_point (value : Nat) :
    iterate value (Nat.sqrt value) = (Nat.sqrt value, 1) := by
  have nondecreasing : Nat.sqrt value ≤ (Nat.sqrt value + value / Nat.sqrt value) / 2 := by
    by_cases zero : Nat.sqrt value = 0
    · simp only [zero, Nat.zero_add, Nat.div_zero, Nat.zero_div]
      exact Nat.le_refl _
    · have quotient := (Nat.le_div_iff_mul_le (Nat.pos_of_ne_zero zero)).mpr (Nat.sqrt_le value)
      omega
  rw [iterate]
  split_ifs with decreased
  · exact False.elim (by omega)
  · rfl

theorem next_gap_halves (value estimate : Nat) (above : Nat.sqrt value < estimate) :
    (estimate + value / estimate) / 2 - Nat.sqrt value ≤ (estimate - Nat.sqrt value) / 2 := by
  have positive : 0 < estimate := Nat.zero_lt_of_lt above
  have quotient : value / estimate ≤ Nat.sqrt value := by
    apply Nat.le_of_lt_succ
    apply (Nat.div_lt_iff_lt_mul positive).mpr
    exact (Nat.lt_succ_sqrt value).trans_le
      (Nat.mul_le_mul_left (Nat.sqrt value + 1) (Nat.succ_le_iff.mpr above))
  have average := Nat.div_le_div_right (Nat.add_le_add_left quotient estimate) (c := 2)
  omega

theorem iterate_cost_log (value estimate : Nat)
    (upper : value < (estimate + 1) * (estimate + 1)) :
    (iterate value estimate).2 ≤ Nat.log2 (estimate - Nat.sqrt value) + 2 := by
  revert upper
  induction estimate using Nat.strong_induction_on with
  | h estimate ih =>
      intro upper
      rw [iterate]
      split_ifs with decreased
      · have oldLower : Nat.sqrt value ≤ estimate := by
          apply Nat.le_of_lt_succ
          apply Nat.sqrt_lt'.mpr
          simpa only [Nat.pow_two] using upper
        have nextUpper := next_upper value estimate (Nat.zero_lt_of_lt decreased)
        have nextLower : Nat.sqrt value ≤ (estimate + value / estimate) / 2 := by
          apply Nat.le_of_lt_succ
          apply Nat.sqrt_lt'.mpr
          simpa only [Nat.pow_two] using nextUpper
        by_cases root : (estimate + value / estimate) / 2 = Nat.sqrt value
        · rw [root, root_is_stopping_point]
          change 1 + 1 ≤ _
          omega
        · have above : Nat.sqrt value < estimate := by omega
          have halves := next_gap_halves value estimate above
          have gapPositive : 0 < (estimate + value / estimate) / 2 - Nat.sqrt value := by omega
          have twice : 2 * ((estimate + value / estimate) / 2 - Nat.sqrt value) ≤
              estimate - Nat.sqrt value := by omega
          have logarithms := logarithm_monotone _ _ twice
          rw [Nat.log2_two_mul gapPositive.ne'] at logarithms
          have later := ih _ decreased nextUpper
          change (iterate value ((estimate + value / estimate) / 2)).2 + 1 ≤ _
          omega
      · change 1 ≤ _
        omega

theorem manual_cost_log (value : Nat) : (manual value).2 ≤ Nat.log2 value + 2 := by
  by_cases small : value < 2
  · simp only [manual, ite_eq_left small]
    omega
  · rw [manual, ite_eq_right small]
    exact (iterate_cost_log value value (by nlinarith)).trans
      (Nat.add_le_add_right (logarithm_monotone _ _ (Nat.sub_le value _)) 2)

end Cryptopals.ManualIntegerSquareRoot
