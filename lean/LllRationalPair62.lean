import Mathlib.Data.Rat.Cast.Order
import Mathlib.Tactic.FieldSimp
import Mathlib.Tactic.Ring

set_option autoImplicit false

/-! Integer-pair arithmetic underlying the Python manual and C# LLL
rationals. Their gcd normalization only changes the representative, not the
rational value. -/
namespace Cryptopals.LllRationalPair62

structure Pair where
  numerator : Int
  denominator : Int

def value (a : Pair) : Rat :=
  (a.numerator : Rat) / (a.denominator : Rat)

def add (a b : Pair) : Pair :=
  ⟨a.numerator * b.denominator + b.numerator * a.denominator,
   a.denominator * b.denominator⟩

def mul (a b : Pair) : Pair :=
  ⟨a.numerator * b.numerator, a.denominator * b.denominator⟩

def neg (a : Pair) : Pair :=
  ⟨-a.numerator, a.denominator⟩

def div (a b : Pair) : Pair :=
  ⟨a.numerator * b.denominator, a.denominator * b.numerator⟩

def scale (a : Pair) (factor : Int) : Pair :=
  ⟨a.numerator * factor, a.denominator * factor⟩

def less (a b : Pair) : Prop :=
  a.numerator * b.denominator < b.numerator * a.denominator

theorem less_iff_value_lt (a b : Pair)
    (ha : 0 < a.denominator) (hb : 0 < b.denominator) :
    less a b ↔ value a < value b := by
  have ha' : (0 : Rat) < a.denominator := by exact_mod_cast ha
  have hb' : (0 : Rat) < b.denominator := by exact_mod_cast hb
  simp only [less, value]
  rw [div_lt_div_iff₀ ha' hb']
  simp only [← Int.cast_mul, Int.cast_lt]

theorem add_value (a b : Pair)
    (ha : a.denominator ≠ 0) (hb : b.denominator ≠ 0) :
    value (add a b) = value a + value b := by
  have ha' : (a.denominator : Rat) ≠ 0 := by exact_mod_cast ha
  have hb' : (b.denominator : Rat) ≠ 0 := by exact_mod_cast hb
  simp only [value, add, Int.cast_add, Int.cast_mul]
  field_simp

theorem mul_value (a b : Pair)
    (ha : a.denominator ≠ 0) (hb : b.denominator ≠ 0) :
    value (mul a b) = value a * value b := by
  have ha' : (a.denominator : Rat) ≠ 0 := by exact_mod_cast ha
  have hb' : (b.denominator : Rat) ≠ 0 := by exact_mod_cast hb
  simp only [value, mul, Int.cast_mul]
  field_simp

theorem neg_value (a : Pair) : value (neg a) = -value a := by
  simp only [value, neg, Int.cast_neg, neg_div]

theorem div_value (a b : Pair)
    (ha : a.denominator ≠ 0) (hb : b.denominator ≠ 0)
    (bn : b.numerator ≠ 0) :
    value (div a b) = value a / value b := by
  have ha' : (a.denominator : Rat) ≠ 0 := by exact_mod_cast ha
  have hb' : (b.denominator : Rat) ≠ 0 := by exact_mod_cast hb
  have bn' : (b.numerator : Rat) ≠ 0 := by exact_mod_cast bn
  simp only [value, div, Int.cast_mul]
  field_simp

theorem scale_value (a : Pair) (factor : Int)
    (ha : a.denominator ≠ 0) (hf : factor ≠ 0) :
    value (scale a factor) = value a := by
  have ha' : (a.denominator : Rat) ≠ 0 := by exact_mod_cast ha
  have hf' : (factor : Rat) ≠ 0 := by exact_mod_cast hf
  simp only [value, scale, Int.cast_mul]
  field_simp

end Cryptopals.LllRationalPair62
