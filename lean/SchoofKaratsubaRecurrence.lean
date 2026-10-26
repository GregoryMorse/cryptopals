import SchoofKaratsubaShape

set_option autoImplicit false

/-! Explicit source recurrences. Unbalanced schoolbook leaves admit a
universal quadratic bound. Equal-length children admit the sharper
three-branch recurrence, stated without real logarithms or heuristics. -/
namespace Cryptopals.SchoofKaratsubaRecurrence

theorem quadratic_node (width child : Nat) (large : 64 ≤ width) (half : 2 * child ≤ width + 1) :
    3 * (64 * child ^ 2) + 20 * width + 32 ≤ 64 * width ^ 2 := by
  have squared := Nat.pow_le_pow_left half 2
  have largeSquared := Nat.mul_le_mul_right width large
  nlinarith

theorem quadratic_leaf (left right width cost : Nat) (positive : 1 ≤ width)
    (hl : left ≤ width) (hr : right ≤ width) :
    left * (right * cost + 4) + 1 ≤ 64 * width ^ 2 * (cost + 1) := by
  have product := Nat.mul_le_mul hl hr
  have weighted := Nat.mul_le_mul_right cost product
  have square := Nat.mul_le_mul_right width positive
  nlinarith

theorem quadratic_node_offset (width child : Nat) (large : 64 ≤ width) (half : 2 * child ≤ width + 1) :
    3 * (64 * (child + 1) ^ 2) + 20 * width + 32 ≤ 64 * (width + 1) ^ 2 := by
  have squared := Nat.pow_le_pow_left (show 2 * (child+1) ≤ width+3 by omega) 2
  have largeSquared := Nat.mul_le_mul_right width large
  nlinarith

def balancedBudget : Nat → Nat
  | 0 => 5000
  | depth + 1 => 3 * balancedBudget depth + 52 * 2 ^ (depth + 1)

theorem balanced_budget_identity (depth : Nat) : balancedBudget depth + 104 * 2 ^ depth = 5104 * 3 ^ depth := by
  induction depth with
  | zero => norm_num [balancedBudget]
  | succ depth ih => simp only [balancedBudget,pow_succ]; nlinarith

theorem balanced_budget_upper (depth : Nat) : balancedBudget depth ≤ 5104 * 3 ^ depth := by
  have same := balanced_budget_identity depth
  omega

theorem balanced_budget_lower (depth : Nat) : 5000 ≤ balancedBudget depth := by
  induction depth with
  | zero => exact Nat.le_refl _
  | succ depth ih => rw [balancedBudget]; omega

theorem equal_leaf (width cost : Nat) (small : width < 64) :
    width * (width * cost + 4) + 1 ≤ 5000 * (cost + 1) := by
  have squared := Nat.pow_le_pow_left (show width ≤ 63 by omega) 2
  have weighted := Nat.mul_le_mul_right cost squared
  norm_num at weighted
  nlinarith

theorem balanced_node (width depth : Nat) (within : width ≤ 2 ^ (depth + 1)) :
    20 * width + 32 ≤ 52 * 2 ^ (depth + 1) := by
  have one : 1 ≤ 2 ^ (depth+1) := Nat.one_le_pow _ _ (by decide)
  omega

end Cryptopals.SchoofKaratsubaRecurrence
