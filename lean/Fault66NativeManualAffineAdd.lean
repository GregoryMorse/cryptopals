import AffineManualInverse
import AffinePointArithmetic

set_option autoImplicit false
set_option Elab.async false

/-! Source-shaped affine addition using the manual Euclidean inverse. A
failure is explicit. On represented curve points, the vertical branch
returns infinity before inversion and every remaining denominator is nonzero.
The host integer-to-field representation is a separate interpretation step. -/
namespace Cryptopals.Fault66NativeManualAffineAdd

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineManualInverse

variable (p : Nat) [Fact (Nat.Prime p)]

def sourceAdd (a : ZMod p) : Raw (ZMod p) → Raw (ZMod p) →
    Except Unit (Raw (ZMod p))
  | none, right => .ok right
  | left, none => .ok left
  | some (x₁, y₁), some (x₂, y₂) =>
      if x₁ = x₂ ∧ y₁ + y₂ = 0 then .ok none else
        let same := (x₁, y₁) = (x₂, y₂)
        let numerator := if same then 3 * x₁ * x₁ + a else y₂ - y₁
        let denominator := if same then 2 * y₁ else x₂ - x₁
        match divide p numerator denominator with
        | .error _ => .error ()
        | .ok m => .ok (some
            (m * m - x₁ - x₂, m * (x₁ - (m * m - x₁ - x₂)) - y₁))

theorem source_add_eq_affine (a b : ZMod p)
    (left right : (curve a b).Point) :
    sourceAdd p a (encode left) (encode right) =
      .ok (add a (encode left) (encode right)) := by
  cases left with
  | zero => cases right <;> rfl
  | some x₁ y₁ onLeft =>
      cases right with
      | zero => rfl
      | some x₂ y₂ onRight =>
          by_cases vertical : x₁ = x₂ ∧ y₁ + y₂ = 0
          · simp [sourceAdd, add, vertical, encode]
          · have denominatorNonzero :
                (if (x₁, y₁) = (x₂, y₂) then 2 * y₁ else x₂ - x₁) ≠ 0 := by
              split_ifs with same
              · obtain ⟨rfl, rfl⟩ := Prod.mk.inj same
                exact tangent_denominator_nonzero x₁ y₁ vertical
              · exact secant_denominator_nonzero a b x₁ y₁ x₂ y₂
                  onLeft.1 onRight.1 vertical same
            simp only [sourceAdd, add, encode, vertical, ↓reduceIte]
            rw [divide_exact p _ _ denominatorNonzero]
            simp only [slope]
            split_ifs <;> rfl

theorem source_add_eq_group (a b : ZMod p)
    (left right : (curve a b).Point) :
    sourceAdd p a (encode left) (encode right) =
      .ok (encode (left + right)) := by
  rw [source_add_eq_affine p a b left right, encode_add]

end Cryptopals.Fault66NativeManualAffineAdd
