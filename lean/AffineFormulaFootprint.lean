import AffineIntegerHeight

set_option autoImplicit false

/-! The actual unreduced operand catalogue for both affine slope branches
and the common output formulas. Its uniform height bound includes partial
products and subtractions, not just the final reduced coordinates. -/
namespace Cryptopals.AffineFormulaFootprint

open Cryptopals.AffineIntegerHeight

structure Coordinates where
  x₁ : Nat
  y₁ : Nat
  x₂ : Nat
  y₂ : Nat
  inverse : Nat
  slope : Nat
  x₃ : Nat

structure Bounded (p : Nat) (v : Coordinates) : Prop where
  x₁ : v.x₁ ≤ p
  y₁ : v.y₁ ≤ p
  x₂ : v.x₂ ≤ p
  y₂ : v.y₂ ≤ p
  inverse : v.inverse ≤ p
  slope : v.slope ≤ p
  x₃ : v.x₃ ≤ p

def footprint (p : Nat) (a : Int) (v : Coordinates) : List Int :=
  [p, 2, 3, a, v.x₁, v.y₁, v.x₂, v.y₂, v.inverse, v.slope, v.x₃,
    3 * v.x₁, 3 * v.x₁ * v.x₁, 3 * v.x₁ * v.x₁ + a, 2 * v.y₁,
    (v.y₂ : Int) - v.y₁, (v.x₂ : Int) - v.x₁,
    (3 * v.x₁ * v.x₁ + a) * v.inverse, ((v.y₂ : Int) - v.y₁) * v.inverse,
    (v.y₁ : Int) + v.y₂, (v.slope : Int) * v.slope,
    (v.slope : Int) * v.slope - v.x₁, (v.slope : Int) * v.slope - v.x₁ - v.x₂,
    (v.x₁ : Int) - v.x₃, (v.slope : Int) * ((v.x₁ : Int) - v.x₃),
    (v.slope : Int) * ((v.x₁ : Int) - v.x₃) - v.y₁]

theorem footprint_height (p : Nat) (a : Int) (v : Coordinates) (bounded : Bounded p v) (ha : |a| ≤ p) :
    ∀ value ∈ footprint p a v, |value| ≤ (magnitudeBudget p : Nat) := by
  have envelope := polynomial_envelope p
  have hnum := tangent_numerator p v.x₁ a bounded.x₁ ha
  have hden := tangent_denominator p v.y₁ bounded.y₁
  have hprod := tangent_inverse_product p v.x₁ v.inverse a bounded.x₁ bounded.inverse ha
  have hsprod := secant_inverse_product p v.y₁ v.y₂ v.inverse bounded.y₁ bounded.y₂ bounded.inverse
  have hx := canonical_difference p v.x₂ v.x₁ bounded.x₂ bounded.x₁
  have hy := canonical_difference p v.y₂ v.y₁ bounded.y₂ bounded.y₁
  have hfirst := abscissa_expression p v.slope v.x₁ 0 bounded.slope bounded.x₁ (Nat.zero_le _)
  have hfinal := abscissa_expression p v.slope v.x₁ v.x₂ bounded.slope bounded.x₁ bounded.x₂
  have hdiff := canonical_difference p v.x₁ v.x₃ bounded.x₁ bounded.x₃
  have hordinate := ordinate_product p v.slope v.x₁ v.x₃ bounded.slope bounded.x₁ bounded.x₃
  have hresult := ordinate_expression p v.slope v.x₁ v.x₃ v.y₁ bounded.slope bounded.x₁ bounded.x₃ bounded.y₁
  have hraw := tangent_numerator p v.x₁ 0 bounded.x₁ (by positivity)
  have hsquare := ordinate_product p v.slope v.slope 0 bounded.slope bounded.slope (Nat.zero_le _)
  have hx₁ : (v.x₁ : Int) ≤ p := by exact_mod_cast bounded.x₁
  have hy₁ : (v.y₁ : Int) ≤ p := by exact_mod_cast bounded.y₁
  have hx₂ : (v.x₂ : Int) ≤ p := by exact_mod_cast bounded.x₂
  have hy₂ : (v.y₂ : Int) ≤ p := by exact_mod_cast bounded.y₂
  have hi : (v.inverse : Int) ≤ p := by exact_mod_cast bounded.inverse
  have hm : (v.slope : Int) ≤ p := by exact_mod_cast bounded.slope
  have hx₃ : (v.x₃ : Int) ≤ p := by exact_mod_cast bounded.x₃
  have hsum : |(v.y₁ : Int) + v.y₂| ≤ 2 * (p : Int) := by
    rw [abs_of_nonneg (by positivity)]
    omega
  simp only [Nat.cast_zero, sub_zero, add_zero] at hfirst hraw hsquare
  have cubeNonnegative : 0 ≤ (p : Int) ^ 3 := by positivity
  have squareNonnegative : 0 ≤ (p : Int) ^ 2 := by positivity
  norm_num [abs_mul] at envelope hnum hden hprod hsprod hx hy hfirst hfinal hdiff hordinate hresult hraw hsquare
  simp only [footprint, List.forall_mem_cons]
  repeat' constructor
  all_goals norm_num [abs_mul]
  all_goals linarith

theorem footprint_binary_size (p bits : Nat) (a : Int) (v : Coordinates)
    (bounded : Bounded p v) (ha : |a| ≤ p) (within : p < 2 ^ bits) :
    ∀ value ∈ footprint p a v, value.natAbs.size ≤ 3 * bits + 4 := by
  intro value member
  exact expression_binary_size p bits within value (footprint_height p a v bounded ha value member)

end Cryptopals.AffineFormulaFootprint
