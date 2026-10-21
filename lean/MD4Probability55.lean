import Solution7_55

namespace Cryptopals.MD4Probability55

def majorityBit (a b c : Bool) : Bool :=
  (a && b) || (a && c) || (b && c)

/-- Naito's missing b4,32=c4,32 condition is exactly what makes the
    second-round majority independent of a5,32. -/
theorem majority_independent_iff (b c : Bool) :
    (∀ old new, majorityBit old b c = majorityBit new b c) ↔ b = c := by
  cases b <;> cases c <;> decide

/-- Toggling d2,20 while leaving a2,20 unchanged breaks a previously
    satisfied equality, explaining the failed c5,29 correction. -/
theorem toggled_equal_bit_breaks_condition (d2 a2 : Bool) (equal : d2 = a2) :
    (!d2) ≠ a2 := by
  subst a2
  cases d2 <;> decide

/-- Independent uniform model for the three disjoint ways the c5,26 repair
    succeeds: probabilities 1/2, 1/4, and 1/8. -/
def c5Repair (a b c : Bool) : Bool :=
  !a || (a && !b) || (a && b && c)

def c6Repair (a b : Bool) : Bool := !(a && b)

theorem c5_repair_seven_of_eight :
    ((List.range 8).filter fun mask =>
      c5Repair (mask.testBit 0) (mask.testBit 1) (mask.testBit 2)).length = 7 := by
  decide +kernel

theorem c6_repair_three_of_four :
    ((List.range 4).filter fun mask =>
      c6Repair (mask.testBit 0) (mask.testBit 1)).length = 3 := by
  decide +kernel

/-- Ten independent fair bits model the two pairs of omitted/remaining
    conditions, one separate condition, and the 7/8 and 3/4 repairs. -/
def wangModelSuccess (mask : Nat) : Bool :=
  mask.testBit 0 && mask.testBit 1 && mask.testBit 2 &&
  mask.testBit 3 && mask.testBit 4 &&
  c5Repair (mask.testBit 5) (mask.testBit 6) (mask.testBit 7) &&
  c6Repair (mask.testBit 8) (mask.testBit 9)

theorem wang_model_21_of_1024 :
    ((List.range 1024).filter wangModelSuccess).length = 21 := by
  decide +kernel

theorem naito_two_remaining_bits_one_of_four :
    ((List.range 4).filter fun mask =>
      mask.testBit 0 && mask.testBit 1).length = 1 := by
  decide +kernel

/-- Conditional failure factors may vary across attempts. If each has at
    most three failing outcomes among four, their product is bounded by the
    constant `3/4` model without an identical-trials assumption. -/
theorem conditional_failure_product_le (failures : List Nat)
    (bounded : ∀ q ∈ failures, q ≤ 3) :
    failures.prod ≤ 3 ^ failures.length := by
  induction failures with
  | nil => simp
  | cons q rest ih =>
      have hq : q ≤ 3 := bounded q (by simp)
      have hrest : ∀ r ∈ rest, r ≤ 3 := by
        intro r hr
        exact bounded r (by simp [hr])
      simpa [Nat.pow_succ, Nat.mul_comm] using Nat.mul_le_mul hq (ih hrest)

/-- Exact 309-attempt `2^-128` arithmetic for adaptive conditional factors;
    the proof assumes each factor is at most `3/4`, not independence. -/
theorem conditional_309_attempts_meet_128 (failures : List Nat)
    (length : failures.length = 309)
    (bounded : ∀ q ∈ failures, q ≤ 3) :
    failures.prod * 2 ^ 128 ≤ 4 ^ 309 := by
  have productBound := conditional_failure_product_le failures bounded
  rw [length] at productBound
  calc
    failures.prod * 2 ^ 128 ≤ 3 ^ 309 * 2 ^ 128 :=
      Nat.mul_le_mul_right _ productBound
    _ ≤ 4 ^ 309 := by
      exact Cryptopals.Reliability.corrected_309_meets

end Cryptopals.MD4Probability55
