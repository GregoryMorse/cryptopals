import SchoofKaratsubaNodeWork
import SchoofKaratsubaRecurrence

set_option autoImplicit false

/-! Complete recursive arithmetic-core work of the actual guarded source.
Unbalanced fallbacks are charged in full. Equal input lengths, retained
without trimming, give three equal-length recursive pairs at every node. -/
namespace Cryptopals.SchoofKaratsubaRecursiveWork

open IntegerCoefficientMass SchoofTorsionRing SchoofKaratsuba SchoofKaratsubaShape
open SchoofKaratsubaSource SchoofKaratsubaEnvelope SchoofSchoolbookWork SchoofSignedArrayWork
open SchoofKaratsubaNodeWork SchoofKaratsubaRecurrence

def nodeCost (left right : List Int) : Nat :=
  let offset := split left.length right.length
  localCost left right
    (run (left.take offset) (right.take offset))
    (run (addCoefficientLists (left.take offset) (left.drop offset))
      (addCoefficientLists (right.take offset) (right.drop offset)))
    (run (left.drop offset) (right.drop offset))

theorem node_cost_bound (depth : Nat) (left right : List Int) (bits : Nat)
    (balanced : Balanced left.length right.length) (within : max left.length right.length ≤ 2 ^ (depth+1))
    (envelope : height (depth+1) left right < 2 ^ bits) :
    nodeCost left right ≤ (20 * max left.length right.length + 32) * unit bits := by
  have sizes := child_lengths left right balanced
  have halves := (half_depth left.length right.length depth within).2
  have low := (run_mass depth (left.take (split left.length right.length)) (right.take (split left.length right.length))
    (sizes.1.trans halves)).trans (Nat.mul_le_mul_left (5^depth) (Nat.mul_le_mul (mass_take left _) (mass_take right _)))
  have high := (run_mass depth (left.drop (split left.length right.length)) (right.drop (split left.length right.length))
    (sizes.2.1.trans halves)).trans (Nat.mul_le_mul_left (5^depth) (Nat.mul_le_mul (mass_drop left _) (mass_drop right _)))
  have sum := (run_mass depth
    (addCoefficientLists (left.take (split left.length right.length)) (left.drop (split left.length right.length)))
    (addCoefficientLists (right.take (split left.length right.length)) (right.drop (split left.length right.length)))
    (sizes.2.2.trans halves)).trans (Nat.mul_le_mul_left (5^depth) (Nat.mul_le_mul (mass_halves left _) (mass_halves right _)))
  have factor : 5 * (5^depth * (mass left * mass right)) < height (depth+1) left right := by
    unfold height
    simp only [pow_succ]
    have positive : 0 < 5^depth := by positivity
    nlinarith
  have total :
      mass (run (addCoefficientLists (left.take (split left.length right.length)) (left.drop (split left.length right.length)))
        (addCoefficientLists (right.take (split left.length right.length)) (right.drop (split left.length right.length)))) +
      2 * mass (run (left.take (split left.length right.length)) (right.take (split left.length right.length))) +
      2 * mass (run (left.drop (split left.length right.length)) (right.drop (split left.length right.length))) < 2 ^ bits := by
    omega
  have bounds := split_bounds left.length right.length balanced
  have inputs := input_height (depth+1) left right
  have positive := height_positive (depth+1) left right
  apply local_cost_bound left right _ _ _ bits balanced
  · rw [run_length,List.length_take,List.length_take,Nat.min_eq_left bounds.2.1,Nat.min_eq_left bounds.2.2.1]
  · rw [run_length,length_addCoefficientLists,length_addCoefficientLists,List.length_take,List.length_take,
      List.length_drop,List.length_drop,Nat.min_eq_left bounds.2.1,Nat.min_eq_left bounds.2.2.1]
  · rw [run_length,List.length_drop,List.length_drop]
  · exact node_fits left right balanced
  · exact inputs.1.trans envelope
  · exact inputs.2.1.trans envelope
  · omega
  · exact total

def cost (skip : Bool) (left right : List Int) : Nat :=
  if left = [] ∨ right = [] then 1
  else if min left.length right.length < 64 ∨ max left.length right.length > 2 * min left.length right.length then
    convolutionCost skip left right
  else
    let offset := max left.length right.length / 2
    cost skip (left.take offset) (right.take offset) + cost skip (left.drop offset) (right.drop offset) +
      cost skip (addCoefficientLists (left.take offset) (left.drop offset))
        (addCoefficientLists (right.take offset) (right.drop offset)) + nodeCost left right
termination_by max left.length right.length
decreasing_by
  all_goals
    simp_wf
    try simp only [length_addCoefficientLists,List.length_take,List.length_drop]
    omega

theorem cost_quadratic (skip : Bool) (depth : Nat) (left right : List Int) (bits : Nat)
    (within : max left.length right.length ≤ 2 ^ depth) (envelope : height depth left right < 2 ^ bits) :
    cost skip left right ≤ 64 * (max left.length right.length + 1) ^ 2 * unit bits := by
  induction depth generalizing left right with
  | zero =>
      rw [cost]
      split_ifs with empty small
      · exact Nat.succ_le_iff.mpr (by unfold unit; positivity)
      · have inputs := input_height 0 left right
        have charged := convolution_cost_at_bits skip left right bits
          (inputs.1.trans envelope) (inputs.2.1.trans envelope) (inputs.2.2.trans envelope)
        have positive : 1 ≤ max left.length right.length := by
          have nonempty := List.length_pos_iff.mpr (not_or.mp empty).1
          omega
        have bounded := quadratic_leaf left.length right.length (max left.length right.length) (updateBudget bits)
          positive (Nat.le_max_left _ _) (Nat.le_max_right _ _)
        have squared := Nat.pow_le_pow_left (show max left.length right.length ≤ max left.length right.length+1 by omega) 2
        have grown := Nat.mul_le_mul_right (unit bits) (Nat.mul_le_mul_left 64 squared)
        unfold unit at *
        omega
      · simp only [pow_zero] at within
        omega
  | succ depth ih =>
      rw [cost]
      split_ifs with empty small
      · exact Nat.succ_le_iff.mpr (by unfold unit; positivity)
      · have inputs := input_height (depth+1) left right
        have charged := convolution_cost_at_bits skip left right bits
          (inputs.1.trans envelope) (inputs.2.1.trans envelope) (inputs.2.2.trans envelope)
        have positive : 1 ≤ max left.length right.length := by
          have nonempty := List.length_pos_iff.mpr (not_or.mp empty).1
          omega
        have bounded := quadratic_leaf left.length right.length (max left.length right.length) (updateBudget bits)
          positive (Nat.le_max_left _ _) (Nat.le_max_right _ _)
        have grown := Nat.mul_le_mul_right (unit bits) (Nat.mul_le_mul_left 64
          (Nat.pow_le_pow_left (show max left.length right.length ≤ max left.length right.length+1 by omega) 2))
        unfold unit at *
        omega
      · have sizes := child_lengths left right small
        have halves := (half_depth left.length right.length depth within).2
        have low := ih (left.take (split left.length right.length)) (right.take (split left.length right.length))
          (sizes.1.trans halves) ((child_height depth left right _ _ (mass_take left _) (mass_take right _)).trans_lt envelope)
        have high := ih (left.drop (split left.length right.length)) (right.drop (split left.length right.length))
          (sizes.2.1.trans halves) ((child_height depth left right _ _ (mass_drop left _) (mass_drop right _)).trans_lt envelope)
        have sum := ih
          (addCoefficientLists (left.take (split left.length right.length)) (left.drop (split left.length right.length)))
          (addCoefficientLists (right.take (split left.length right.length)) (right.drop (split left.length right.length)))
          (sizes.2.2.trans halves) ((child_height depth left right _ _ (mass_halves left _) (mass_halves right _)).trans_lt envelope)
        have lowMax := Nat.mul_le_mul_right (unit bits) (Nat.mul_le_mul_left 64
          (Nat.pow_le_pow_left (Nat.add_le_add_right sizes.1 1) 2))
        have highMax := Nat.mul_le_mul_right (unit bits) (Nat.mul_le_mul_left 64
          (Nat.pow_le_pow_left (Nat.add_le_add_right sizes.2.1 1) 2))
        have sumMax := Nat.mul_le_mul_right (unit bits) (Nat.mul_le_mul_left 64
          (Nat.pow_le_pow_left (Nat.add_le_add_right sizes.2.2 1) 2))
        have nodeWork := node_cost_bound depth left right bits small within envelope
        have large : 64 ≤ max left.length right.length := by omega
        have half : 2 * upper left.length right.length ≤ max left.length right.length + 1 := by unfold upper split; omega
        have recurrence := Nat.mul_le_mul_right (unit bits) (quadratic_node_offset _ _ large half)
        dsimp only
        simp only [split] at low high sum lowMax highMax sumMax
        nlinarith

theorem cost_equal_length (skip : Bool) (depth : Nat) (left right : List Int) (bits : Nat)
    (equal : left.length = right.length) (within : max left.length right.length ≤ 2 ^ depth)
    (envelope : height depth left right < 2 ^ bits) :
    cost skip left right ≤ balancedBudget depth * unit bits := by
  induction depth generalizing left right with
  | zero =>
      rw [cost]
      split_ifs with empty small
      · rw [balancedBudget]; unfold unit; omega
      · have inputs := input_height 0 left right
        have charged := convolution_cost_at_bits skip left right bits
          (inputs.1.trans envelope) (inputs.2.1.trans envelope) (inputs.2.2.trans envelope)
        have short : left.length < 64 := by simp only [pow_zero] at within; omega
        rw [← equal] at charged
        have bounded := equal_leaf left.length (updateBudget bits) short
        simpa only [balancedBudget,unit] using charged.trans bounded
      · simp only [pow_zero] at within
        omega
  | succ depth ih =>
      rw [cost]
      split_ifs with empty small
      · have lower := balanced_budget_lower (depth+1); unfold unit; nlinarith
      · have inputs := input_height (depth+1) left right
        have charged := convolution_cost_at_bits skip left right bits
          (inputs.1.trans envelope) (inputs.2.1.trans envelope) (inputs.2.2.trans envelope)
        have short : left.length < 64 := by omega
        rw [← equal] at charged
        have bounded := equal_leaf left.length (updateBudget bits) short
        have grown := Nat.mul_le_mul_right (unit bits) (balanced_budget_lower (depth+1))
        unfold unit at *
        omega
      · have sizes := child_lengths left right small
        have halves := (half_depth left.length right.length depth within).2
        have low := ih (left.take (split left.length right.length)) (right.take (split left.length right.length))
          (by simp only [List.length_take,equal]) (sizes.1.trans halves)
          ((child_height depth left right _ _ (mass_take left _) (mass_take right _)).trans_lt envelope)
        have high := ih (left.drop (split left.length right.length)) (right.drop (split left.length right.length))
          (by simp only [List.length_drop,equal]) (sizes.2.1.trans halves)
          ((child_height depth left right _ _ (mass_drop left _) (mass_drop right _)).trans_lt envelope)
        have sum := ih
          (addCoefficientLists (left.take (split left.length right.length)) (left.drop (split left.length right.length)))
          (addCoefficientLists (right.take (split left.length right.length)) (right.drop (split left.length right.length)))
          (by simp only [length_addCoefficientLists,List.length_take,List.length_drop,equal])
          (sizes.2.2.trans halves) ((child_height depth left right _ _ (mass_halves left _) (mass_halves right _)).trans_lt envelope)
        have nodeWork := node_cost_bound depth left right bits small within envelope
        have node := Nat.mul_le_mul_right (unit bits) (balanced_node _ depth within)
        have recurrence : balancedBudget (depth+1) * unit bits =
            3 * (balancedBudget depth * unit bits) + 52 * 2 ^ (depth+1) * unit bits := by rw [balancedBudget]; ring
        dsimp only
        simp only [split] at low high sum
        nlinarith

theorem cost_equal_geometric (skip : Bool) (depth : Nat) (left right : List Int) (bits : Nat)
    (equal : left.length = right.length) (within : max left.length right.length ≤ 2 ^ depth)
    (envelope : height depth left right < 2 ^ bits) :
    cost skip left right ≤ 5104 * 3 ^ depth * unit bits :=
  (cost_equal_length skip depth left right bits equal within envelope).trans
    (Nat.mul_le_mul_right _ (balanced_budget_upper depth))

end Cryptopals.SchoofKaratsubaRecursiveWork
