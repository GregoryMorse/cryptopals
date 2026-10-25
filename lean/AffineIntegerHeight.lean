import AffineCanonicalCoordinates
import EuclidSourceExecution

set_option autoImplicit false

/-! Bounds for unreduced signed integers in the explicit affine formulas.
The raw coefficient's height is explicit: a caller may store a negative
coefficient, so its magnitude is not silently replaced by a field value.
All point, slope, inverse and output coordinates are canonical. -/
namespace Cryptopals.AffineIntegerHeight

theorem canonical_difference (p x y : Nat) (hx : x ≤ p) (hy : y ≤ p) :
    |(x : Int) - (y : Int)| ≤ p := by
  rw [abs_le]
  constructor <;> omega

theorem tangent_numerator (p x : Nat) (a : Int) (hx : x ≤ p) (ha : |a| ≤ p) :
    |3 * (x : Int) * x + a| ≤ 3 * (p : Int) ^ 2 + p := by
  have square : (x : Int) ^ 2 ≤ (p : Int) ^ 2 := pow_le_pow_left₀ (by positivity) (by exact_mod_cast hx) 2
  have triangle := abs_add_le (3 * (x : Int) * x) a
  have positive : 0 ≤ 3 * (x : Int) * x := by positivity
  rw [abs_of_nonneg positive] at triangle
  nlinarith

theorem tangent_denominator (p y : Nat) (hy : y ≤ p) : |2 * (y : Int)| ≤ 2 * (p : Int) := by
  rw [abs_of_nonneg (by positivity)]
  exact_mod_cast Nat.mul_le_mul_left 2 hy

theorem tangent_inverse_product (p x inverse : Nat) (a : Int)
    (hx : x ≤ p) (hi : inverse ≤ p) (ha : |a| ≤ p) :
    |(3 * (x : Int) * x + a) * inverse| ≤ 3 * (p : Int) ^ 3 + p ^ 2 := by
  have numerator := tangent_numerator p x a hx ha
  rw [abs_mul, abs_of_nonneg (by positivity : 0 ≤ (inverse : Int))]
  calc
    _ ≤ (3 * (p : Int) ^ 2 + p) * p := mul_le_mul numerator (by exact_mod_cast hi) (by positivity) (by positivity)
    _ = _ := by ring

theorem secant_inverse_product (p left right inverse : Nat) (hl : left ≤ p) (hr : right ≤ p) (hi : inverse ≤ p) :
    |((right : Int) - left) * inverse| ≤ (p : Int) ^ 2 := by
  rw [abs_mul, abs_of_nonneg (by positivity : 0 ≤ (inverse : Int))]
  calc
    _ ≤ (p : Int) * p := mul_le_mul (canonical_difference p right left hr hl) (by exact_mod_cast hi) (by positivity) (by positivity)
    _ = _ := (pow_two _).symm

theorem abscissa_expression (p slope x₁ x₂ : Nat) (hm : slope ≤ p) (h₁ : x₁ ≤ p) (h₂ : x₂ ≤ p) :
    |(slope : Int) * slope - x₁ - x₂| ≤ (p : Int) ^ 2 + 2 * p := by
  have square : (slope : Int) ^ 2 ≤ (p : Int) ^ 2 := pow_le_pow_left₀ (by positivity) (by exact_mod_cast hm) 2
  rw [abs_le]
  constructor <;> nlinarith [sq_nonneg (slope : Int)]

theorem ordinate_product (p slope x₁ x₃ : Nat) (hm : slope ≤ p) (h₁ : x₁ ≤ p) (h₃ : x₃ ≤ p) :
    |(slope : Int) * ((x₁ : Int) - x₃)| ≤ (p : Int) ^ 2 := by
  rw [abs_mul, abs_of_nonneg (by positivity : 0 ≤ (slope : Int))]
  calc
    _ ≤ (p : Int) * p := mul_le_mul (by exact_mod_cast hm) (canonical_difference p x₁ x₃ h₁ h₃) (by positivity) (by positivity)
    _ = _ := (pow_two _).symm

theorem ordinate_expression (p slope x₁ x₃ y₁ : Nat)
    (hm : slope ≤ p) (h₁ : x₁ ≤ p) (h₃ : x₃ ≤ p) (hy : y₁ ≤ p) :
    |(slope : Int) * ((x₁ : Int) - x₃) - y₁| ≤ (p : Int) ^ 2 + p := by
  have triangle := abs_sub_le ((slope : Int) * ((x₁ : Int) - x₃)) 0 y₁
  simp only [sub_zero, zero_sub, abs_neg, abs_of_nonneg (by positivity : 0 ≤ (y₁ : Int))] at triangle
  have product := ordinate_product p slope x₁ x₃ hm h₁ h₃
  have yBound : (y₁ : Int) ≤ p := by exact_mod_cast hy
  linarith

theorem curve_equation_expression (p x y : Nat) (a b : Int)
    (hx : x ≤ p) (hy : y ≤ p) (ha : |a| ≤ p) (hb : |b| ≤ p) :
    |(y : Int) ^ 2 - ((x : Int) ^ 3 + a * x + b)| ≤ (p : Int) ^ 3 + 2 * p ^ 2 + p := by
  have square : |(y : Int) ^ 2| ≤ (p : Int) ^ 2 := by
    rw [abs_pow, abs_of_nonneg (by positivity)]
    exact pow_le_pow_left₀ (by positivity) (by exact_mod_cast hy) 2
  have cube : |(x : Int) ^ 3| ≤ (p : Int) ^ 3 := by
    rw [abs_pow, abs_of_nonneg (by positivity)]
    exact pow_le_pow_left₀ (by positivity) (by exact_mod_cast hx) 3
  have product : |a * (x : Int)| ≤ (p : Int) ^ 2 := by
    rw [abs_mul, abs_of_nonneg (by positivity : 0 ≤ (x : Int))]
    have xBound : (x : Int) ≤ p := by exact_mod_cast hx
    simpa only [pow_two] using mul_le_mul ha xBound (by positivity) (by positivity)
  have first := abs_add_le ((x : Int) ^ 3) (a * x)
  have second := abs_add_le ((x : Int) ^ 3 + a * x) b
  have final := abs_sub_le ((y : Int) ^ 2) 0 ((x : Int) ^ 3 + a * x + b)
  simp only [sub_zero, zero_sub, abs_neg] at final
  linarith

def magnitudeBudget (p : Nat) : Nat := 8 * (p + 1) ^ 3

theorem polynomial_envelope (p : Nat) :
    3 * (p : Int) ^ 3 + 3 * p ^ 2 + 3 * p + 3 ≤ (magnitudeBudget p : Nat) := by
  unfold magnitudeBudget
  push_cast
  nlinarith [pow_nonneg (by positivity : 0 ≤ (p : Int)) 3, sq_nonneg (p : Int)]

theorem envelope_binary_bound (p bits : Nat) (within : p < 2 ^ bits) : magnitudeBudget p < 2 ^ (3 * bits + 4) := by
  have small : p + 1 ≤ 2 ^ bits := by omega
  have power := Nat.pow_le_pow_left small 3
  have multiplied := Nat.mul_le_mul_left 8 power
  have exactPower : 8 * (2 ^ bits : Nat) ^ 3 = 2 ^ (3 * bits + 3) := by
    rw [← pow_mul, pow_add]
    ring
  rw [exactPower] at multiplied
  have strict : 2 ^ (3 * bits + 3) < 2 ^ (3 * bits + 4) := Nat.pow_lt_pow_right (by decide) (by omega)
  exact multiplied.trans_lt strict

theorem expression_binary_size (p bits : Nat) (within : p < 2 ^ bits) (value : Int)
    (bounded : |value| ≤ (magnitudeBudget p : Nat)) : value.natAbs.size ≤ 3 * bits + 4 := by
  have natural : value.natAbs ≤ magnitudeBudget p := by
    rw [← Int.natCast_natAbs] at bounded
    exact_mod_cast bounded
  exact Nat.size_le.2 (natural.trans_lt (envelope_binary_bound p bits within))

end Cryptopals.AffineIntegerHeight
