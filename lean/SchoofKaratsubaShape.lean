import IntegerCoefficientMass

set_option autoImplicit false

/-! Exact source array spans and every balanced split/write boundary.
The native arrays keep their zero high cells; no normalization is used. -/
namespace Cryptopals.SchoofKaratsubaShape

def span (left right : Nat) : Nat := if left = 0 ∨ right = 0 then 0 else left + right - 1
def split (left right : Nat) : Nat := max left right / 2
def upper (left right : Nat) : Nat := max left right - split left right
def Balanced (left right : Nat) : Prop := ¬ (min left right < 64 ∨ max left right > 2 * min left right)

theorem span_zero_left (right : Nat) : span 0 right = 0 := by simp only [span, true_or, ↓reduceIte]
theorem span_zero_right (left : Nat) : span left 0 = 0 := by simp only [span, or_true, ↓reduceIte]
theorem span_positive (left right : Nat) (hl : 0 < left) (hr : 0 < right) :
    span left right = left + right - 1 := by rw [span, ite_eq_right (by omega)]
theorem span_bound (left right : Nat) : span left right ≤ left + right := by unfold span; split_ifs <;> omega

theorem split_bounds (left right : Nat) (balanced : Balanced left right) :
    32 ≤ split left right ∧ split left right ≤ left ∧ split left right ≤ right ∧
      left - split left right ≤ upper left right ∧ right - split left right ≤ upper left right ∧
      split left right ≤ upper left right := by
  unfold Balanced upper split at *
  omega

theorem child_lengths_decrease (left right : Nat) (balanced : Balanced left right) :
    split left right < max left right ∧ upper left right < max left right := by
  unfold Balanced upper split at *
  omega

theorem half_depth (left right depth : Nat) (bounded : max left right ≤ 2 ^ (depth + 1)) :
    split left right ≤ 2 ^ depth ∧ upper left right ≤ 2 ^ depth := by
  unfold upper split
  rw [pow_succ] at bounded
  omega

theorem sum_lengths_bound (left right : Nat) (balanced : Balanced left right) :
    max (split left right) (left - split left right) ≤ upper left right ∧
      max (split left right) (right - split left right) ≤ upper left right := by
  obtain ⟨_,_,_,hl,hr,hs⟩ := split_bounds left right balanced
  omega

theorem subtraction_fits (left right : Nat) (balanced : Balanced left right) :
    span (split left right) (split left right) ≤
        span (max (split left right) (left - split left right)) (max (split left right) (right - split left right)) ∧
      span (left - split left right) (right - split left right) ≤
        span (max (split left right) (left - split left right)) (max (split left right) (right - split left right)) := by
  have bounds := split_bounds left right balanced
  unfold span
  split_ifs <;> omega

theorem assembly_fits (left right : Nat) (balanced : Balanced left right) :
    span (split left right) (split left right) ≤ span left right ∧
      split left right + span (max (split left right) (left - split left right))
        (max (split left right) (right - split left right)) ≤ span left right ∧
      2 * split left right + span (left - split left right) (right - split left right) ≤ span left right := by
  have bounds := split_bounds left right balanced
  unfold Balanced span split at *
  split_ifs <;> omega

theorem child_product_lengths (left right : Nat) (balanced : Balanced left right) :
    span (split left right) (split left right) ≤ 2 * upper left right ∧
      span (left - split left right) (right - split left right) ≤ 2 * upper left right ∧
      span (max (split left right) (left - split left right))
        (max (split left right) (right - split left right)) ≤ 2 * upper left right := by
  have bounds := split_bounds left right balanced
  have sums := sum_lengths_bound left right balanced
  have low := span_bound (split left right) (split left right)
  have high := span_bound (left - split left right) (right - split left right)
  have middle := span_bound (max (split left right) (left - split left right))
    (max (split left right) (right - split left right))
  omega

theorem node_iterations (left right : Nat) (balanced : Balanced left right) :
    max (split left right) (left - split left right) + max (split left right) (right - split left right) +
      2 * span (split left right) (split left right) +
      span (max (split left right) (left - split left right)) (max (split left right) (right - split left right)) +
      2 * span (left - split left right) (right - split left right) ≤ 12 * max left right := by
  have products := child_product_lengths left right balanced
  have sums := sum_lengths_bound left right balanced
  have upperBound : upper left right ≤ max left right := by unfold upper; omega
  omega

theorem equal_children (width : Nat) :
    max (split width width) (width - split width width) = upper width width := by
  unfold upper split
  omega

end Cryptopals.SchoofKaratsubaShape
