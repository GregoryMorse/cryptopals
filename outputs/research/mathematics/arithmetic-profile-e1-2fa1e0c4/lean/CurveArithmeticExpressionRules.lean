import CurveArithmeticPowerModel
import CurveArithmeticSubstitutionModel
import Mathlib.Data.Nat.Sqrt

set_option autoImplicit false
set_option Elab.async false

/-! Elementary expression laws for the original-input size substitution.
Large field values are handled by bit-width laws, never by comparing the
field value to its bit length. Every expression rule is a kernel theorem. -/
namespace Cryptopals.CurveArithmeticExpressionRules

open CurveArithmeticPowerModel

theorem of_le_radius (value size : Nat) (within : value ≤ size) : Bounded value size 1 1 :=
  within.trans (size_bound size)

theorem of_upper (value upper size coefficient degree : Nat) (within : value ≤ upper)
    (bound : Bounded upper size coefficient degree) : Bounded value size coefficient degree := within.trans bound

theorem canonical_constants (value size coefficient degree cap exponent : Nat)
    (constant : coefficient = cap) (power : degree = exponent)
    (bound : Bounded value size coefficient degree) : Bounded value size cap exponent := by
  cases constant
  cases power
  exact bound

theorem remainder (value divisor size coefficient degree : Nat) (bound : Bounded value size coefficient degree) :
    Bounded (value % divisor) size coefficient degree := (Nat.mod_le value divisor).trans bound

theorem minimum_left (left right size coefficient degree : Nat) (bound : Bounded left size coefficient degree) :
    Bounded (min left right) size coefficient degree := (Nat.min_le_left _ _).trans bound

theorem minimum_right (left right size coefficient degree : Nat) (bound : Bounded right size coefficient degree) :
    Bounded (min left right) size coefficient degree := (Nat.min_le_right _ _).trans bound

theorem square_root (value size coefficient degree : Nat) (bound : Bounded value size coefficient degree) :
    Bounded value.sqrt size coefficient degree := (Nat.sqrt_le_self value).trans bound

theorem product_bits (left right : Nat) : (left*right).size ≤ left.size+right.size := by
  apply Nat.size_le.mpr
  rw [pow_add]
  exact (Nat.mul_le_mul_left left (Nat.le_of_lt (Nat.lt_size_self right))).trans_lt
    (Nat.mul_lt_mul_of_pos_right (Nat.lt_size_self left) (by positivity))

theorem sum_bits (left right : Nat) : (left+right).size ≤ left.size+right.size+1 := by
  apply Nat.size_le.mpr
  have first := (Nat.lt_size_self left).trans_le
    (Nat.pow_le_pow_right (by decide : 1 ≤ 2) (Nat.le_add_right left.size right.size))
  have second := (Nat.lt_size_self right).trans_le
    (Nat.pow_le_pow_right (by decide : 1 ≤ 2) (Nat.le_add_left right.size left.size))
  rw [pow_succ]
  omega

theorem power_bits (value exponent : Nat) : (value^exponent).size ≤ exponent*value.size+1 := by
  induction exponent with
  | zero => simp only [pow_zero, Nat.size_one, Nat.zero_mul, Nat.zero_add, le_refl]
  | succ exponent ih =>
      rw [pow_succ]
      have bound := product_bits (value^exponent) value
      rw [Nat.add_mul, Nat.one_mul]
      omega

theorem subtraction_bits (left right : Nat) : (left-right).size ≤ left.size :=
  Nat.size_le_size (Nat.sub_le left right)

theorem division_bits (left right : Nat) : (left/right).size ≤ left.size :=
  Nat.size_le_size (Nat.div_le_self left right)

theorem remainder_bits (left right : Nat) : (left%right).size ≤ left.size :=
  Nat.size_le_size (Nat.mod_le left right)

theorem sqrt_bits (value : Nat) : value.sqrt.size ≤ value.size :=
  Nat.size_le_size (Nat.sqrt_le_self value)

theorem binary_power_bits (exponent : Nat) : (2^exponent).size = exponent+1 := Nat.size_pow

theorem choose_dependent (condition : Prop) [Decidable condition]
    (left : condition → Nat) (right : ¬condition → Nat) (size coefficient degree : Nat)
    (first : ∀ proof, Bounded (left proof) size coefficient degree)
    (second : ∀ proof, Bounded (right proof) size coefficient degree) :
    Bounded (dite condition left right) size coefficient degree := by
  split <;> first | exact first _ | exact second _

structure Certificate (claim : Nat → Nat → Prop) where
  coefficient : Nat
  degree : Nat
  bound : claim coefficient degree

end Cryptopals.CurveArithmeticExpressionRules
