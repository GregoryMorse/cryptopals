import CurveArithmeticExpressionRules
import Mathlib.Data.Int.Lemmas

set_option autoImplicit false
set_option Elab.async false

/-! Width relations used when substituting original large fields and
signed inputs. These bounds do not replace a value by its bit length. -/
namespace Cryptopals.CurveArithmeticBitRelations

theorem minimum_bits_left (left right : Nat) : (min left right).size ≤ left.size :=
  Nat.size_le_size (Nat.min_le_left _ _)

theorem minimum_bits_right (left right : Nat) : (min left right).size ≤ right.size :=
  Nat.size_le_size (Nat.min_le_right _ _)

theorem maximum_bits (left right : Nat) : (max left right).size ≤ left.size+right.size+1 :=
  (Nat.size_le_size (max_le (Nat.le_add_right _ _) (Nat.le_add_left _ _))).trans
    (CurveArithmeticExpressionRules.sum_bits left right)

theorem predecessor_bits (value : Nat) : value.pred.size ≤ value.size :=
  Nat.size_le_size (Nat.pred_le value)

theorem successor_bits (value : Nat) : value.succ.size ≤ value.size+2 := by
  simpa only [Nat.size_one, Nat.add_assoc] using CurveArithmeticExpressionRules.sum_bits value 1

theorem conditional_bits (condition : Prop) [Decidable condition] (left right size coefficient degree : Nat)
    (first : CurveArithmeticPowerModel.Bounded left.size size coefficient degree)
    (second : CurveArithmeticPowerModel.Bounded right.size size coefficient degree) :
    CurveArithmeticPowerModel.Bounded (if condition then left else right).size size coefficient degree := by
  split <;> assumption

theorem signed_negation_bits (value : Int) : (-value).natAbs.size ≤ value.natAbs.size := by
  simp only [Int.natAbs_neg, le_refl]

theorem signed_product_bits (left right : Int) : (left*right).natAbs.size ≤ left.natAbs.size+right.natAbs.size := by
  rw [Int.natAbs_mul]
  exact CurveArithmeticExpressionRules.product_bits _ _

theorem signed_sum_bits (left right : Int) : (left+right).natAbs.size ≤ left.natAbs.size+right.natAbs.size+1 :=
  (Nat.size_le_size (Int.natAbs_add_le left right)).trans
    (CurveArithmeticExpressionRules.sum_bits _ _)

theorem signed_difference_bits (left right : Int) :
    (left-right).natAbs.size ≤ left.natAbs.size+right.natAbs.size+1 := by
  simpa only [sub_eq_add_neg, Int.natAbs_neg] using signed_sum_bits left (-right)

end Cryptopals.CurveArithmeticBitRelations
