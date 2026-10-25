import AffineManualInverse

set_option autoImplicit false

/-! Complete explicit affine addition through handwritten Euclid. Every
valid input branch returns the actual group sum; denominator success is
derived from the input equations and the branch tests, never supplied. -/
namespace Cryptopals.AffineManualAddition

open Cryptopals.AffinePointArithmetic

variable (p : Nat) [Fact (Nat.Prime p)]

def manualSlope (a x₁ y₁ x₂ y₂ : ZMod p) : Except Unit (ZMod p) :=
  if (x₁, y₁) = (x₂, y₂) then
    Cryptopals.AffineManualInverse.divide p (3 * x₁ * x₁ + a) (2 * y₁)
  else Cryptopals.AffineManualInverse.divide p (y₂ - y₁) (x₂ - x₁)

def add (a : ZMod p) : Raw (ZMod p) → Raw (ZMod p) → Except Unit (Raw (ZMod p))
  | none, right => .ok right
  | left, none => .ok left
  | some (x₁, y₁), some (x₂, y₂) =>
      if x₁ = x₂ ∧ y₁ + y₂ = 0 then .ok none else do
        let m ← manualSlope p a x₁ y₁ x₂ y₂
        let x₃ := m * m - x₁ - x₂
        return some (x₃, m * (x₁ - x₃) - y₁)

theorem slope_nonvertical (a b x₁ y₁ x₂ y₂ : ZMod p)
    (left : (curve a b).Equation x₁ y₁) (right : (curve a b).Equation x₂ y₂)
    (nonvertical : ¬(x₁ = x₂ ∧ y₁ + y₂ = 0)) :
    manualSlope p a x₁ y₁ x₂ y₂ = .ok (slope a x₁ y₁ x₂ y₂) := by
  by_cases same : (x₁, y₁) = (x₂, y₂)
  · obtain ⟨sameX, sameY⟩ := Prod.mk.inj same
    have denominator : 2 * y₁ ≠ 0 := tangent_denominator_nonzero x₁ y₁ (by
      intro vertical
      apply nonvertical
      exact ⟨sameX, by simpa only [← sameY] using vertical.2⟩)
    simp only [manualSlope, slope, ite_eq_left same,
      Cryptopals.AffineManualInverse.divide_exact p _ _ denominator]
  · have denominator := secant_denominator_nonzero a b x₁ y₁ x₂ y₂ left right nonvertical same
    simp only [manualSlope, slope, ite_eq_right same,
      Cryptopals.AffineManualInverse.divide_exact p _ _ denominator]

theorem add_identity_left (a : ZMod p) (right : Raw (ZMod p)) : add p a none right = .ok right := rfl

theorem add_identity_right (a : ZMod p) (left : Raw (ZMod p)) : add p a left none = .ok left := by
  cases left <;> rfl

theorem add_nonvertical (a b x₁ y₁ x₂ y₂ : ZMod p)
    (left : (curve a b).Equation x₁ y₁) (right : (curve a b).Equation x₂ y₂)
    (nonvertical : ¬(x₁ = x₂ ∧ y₁ + y₂ = 0)) :
    add p a (some (x₁, y₁)) (some (x₂, y₂)) =
      .ok (Cryptopals.AffinePointArithmetic.add a (some (x₁, y₁)) (some (x₂, y₂))) := by
  simp only [add, Cryptopals.AffinePointArithmetic.add, ite_eq_right nonvertical,
    slope_nonvertical p a b x₁ y₁ x₂ y₂ left right nonvertical]
  rfl

theorem add_group (a b : ZMod p) (left right : (curve a b).Point) :
    add p a (encode left) (encode right) = .ok (encode (left + right)) := by
  rw [← encode_add]
  cases left with
  | zero => rfl
  | some x₁ y₁ onLeft =>
      cases right with
      | zero => rfl
      | some x₂ y₂ onRight =>
          by_cases vertical : x₁ = x₂ ∧ y₁ + y₂ = 0
          · simp only [encode, add, Cryptopals.AffinePointArithmetic.add, ite_eq_left vertical]
          · exact add_nonvertical p a b x₁ y₁ x₂ y₂ onLeft.1 onRight.1 vertical

theorem add_ne_error (a b : ZMod p) (left right : (curve a b).Point) :
    add p a (encode left) (encode right) ≠ .error () := by
  rw [add_group]
  intro impossible
  cases impossible

theorem add_closed (a b : ZMod p) (left right : (curve a b).Point) :
    ∃ result : (curve a b).Point, add p a (encode left) (encode right) = .ok (encode result) :=
  ⟨left + right, add_group p a b left right⟩

theorem add_commutes (a b : ZMod p) (left right : (curve a b).Point) :
    add p a (encode left) (encode right) = add p a (encode right) (encode left) := by
  rw [add_group, add_group, add_comm]

theorem add_associates (a b : ZMod p) (first second third : (curve a b).Point) :
    ((add p a (encode first) (encode second)).bind (fun intermediate => add p a intermediate (encode third))) =
      ((add p a (encode second) (encode third)).bind (fun intermediate => add p a (encode first) intermediate)) := by
  rw [add_group, add_group]
  simp only [Except.bind, add_group]
  rw [add_assoc]

theorem add_opposite (a b : ZMod p) (point : (curve a b).Point) :
    add p a (encode point) (negate (encode point)) = .ok none := by
  rw [encode_negate, add_group, add_neg_cancel, encode_zero]

end Cryptopals.AffineManualAddition
