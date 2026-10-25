import ConcreteCurve

set_option autoImplicit false

/-! Explicit short-Weierstrass affine formulas as mathematical programs.
All identity, vertical, tangent and secant branches agree with the actual
elliptic-curve group. No oracle, protocol or native execution is involved. -/
namespace Cryptopals.AffinePointArithmetic

variable {F : Type*} [Field F]

def curve (a b : F) : WeierstrassCurve.Affine F := ⟨0, 0, 0, a, b⟩

abbrev Raw (F : Type*) := Option (F × F)

def encode {a b : F} : (curve a b).Point → Raw F
  | .zero => none
  | .some x y _ => some (x, y)

def negate : Raw F → Raw F
  | none => none
  | some (x, y) => some (x, -y)

def slope [DecidableEq F] (a x₁ y₁ x₂ y₂ : F) : F :=
  if (x₁, y₁) = (x₂, y₂) then (3 * x₁ * x₁ + a) / (2 * y₁) else (y₂ - y₁) / (x₂ - x₁)

def add [DecidableEq F] (a : F) : Raw F → Raw F → Raw F
  | none, right => right
  | left, none => left
  | some (x₁, y₁), some (x₂, y₂) =>
      if x₁ = x₂ ∧ y₁ + y₂ = 0 then none else
        let m := slope a x₁ y₁ x₂ y₂
        let x₃ := m * m - x₁ - x₂
        some (x₃, m * (x₁ - x₃) - y₁)

theorem encode_injective (a b : F) : Function.Injective (encode (a := a) (b := b)) := by
  intro left right same
  cases left with
  | zero => cases right <;> simp_all [encode]
  | some x y onCurve =>
      cases right with
      | zero => simp [encode] at same
      | some otherX otherY otherOnCurve =>
          obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj same)
          rfl

theorem encode_zero (a b : F) : encode (0 : (curve a b).Point) = none := rfl

theorem encode_negate (a b : F) (point : (curve a b).Point) : negate (encode point) = encode (-point) := by
  cases point with
  | zero => rfl
  | some x y onCurve =>
      change some (x, -y) = some (x, -y - 0 * x - 0)
      simp

theorem equal_x_same_or_opposite (a b x₁ y₁ x₂ y₂ : F)
    (left : (curve a b).Equation x₁ y₁) (right : (curve a b).Equation x₂ y₂) (same : x₁ = x₂) :
    y₁ = y₂ ∨ y₁ + y₂ = 0 := by
  have choices := WeierstrassCurve.Affine.Y_eq_of_X_eq left right same
  simpa only [WeierstrassCurve.Affine.negY, curve, zero_mul, sub_zero, eq_neg_iff_add_eq_zero] using choices

theorem nonvertical_same_x (a b x₁ y₁ x₂ y₂ : F)
    (left : (curve a b).Equation x₁ y₁) (right : (curve a b).Equation x₂ y₂)
    (same : x₁ = x₂) (nonvertical : ¬(x₁ = x₂ ∧ y₁ + y₂ = 0)) : y₁ = y₂ :=
  (equal_x_same_or_opposite a b x₁ y₁ x₂ y₂ left right same).resolve_right (fun opposite => nonvertical ⟨same, opposite⟩)

theorem slope_exact [DecidableEq F] (a b x₁ y₁ x₂ y₂ : F)
    (left : (curve a b).Equation x₁ y₁) (right : (curve a b).Equation x₂ y₂)
    (nonvertical : ¬(x₁ = x₂ ∧ y₁ + y₂ = 0)) :
    slope a x₁ y₁ x₂ y₂ = (curve a b).slope x₁ x₂ y₁ y₂ := by
  by_cases sameX : x₁ = x₂
  · have sameY := nonvertical_same_x a b x₁ y₁ x₂ y₂ left right sameX nonvertical
    have notOpposite : y₂ ≠ -y₂ := by
      intro opposite
      exact nonvertical ⟨sameX, by rw [sameY]; exact eq_neg_iff_add_eq_zero.mp opposite⟩
    simp only [slope, sameX, sameY, ite_true, WeierstrassCurve.Affine.slope,
      WeierstrassCurve.Affine.negY, curve, zero_mul, sub_zero, ite_eq_right notOpposite, pow_two]
    congr 1 <;> ring
  · have different : (x₁, y₁) ≠ (x₂, y₂) := by intro same; exact sameX (Prod.mk.inj same).1
    simp only [slope, ite_eq_right different, WeierstrassCurve.Affine.slope, ite_eq_right sameX]
    rw [← neg_sub y₁ y₂, ← neg_sub x₁ x₂, neg_div_neg_eq]

theorem encode_add [DecidableEq F] (a b : F) (left right : (curve a b).Point) :
    add a (encode left) (encode right) = encode (left + right) := by
  cases left with
  | zero => cases right <;> rfl
  | some x₁ y₁ onLeft =>
      cases right with
      | zero => rfl
      | some x₂ y₂ onRight =>
          by_cases vertical : x₁ = x₂ ∧ y₁ + y₂ = 0
          · have opposite : y₁ = (curve a b).negY x₂ y₂ := by
              simpa only [WeierstrassCurve.Affine.negY, curve, zero_mul, sub_zero] using eq_neg_iff_add_eq_zero.mpr vertical.2
            rw [WeierstrassCurve.Affine.Point.add_of_Y_eq vertical.1 opposite]
            simp only [encode, add, ite_eq_left vertical]
          · have notVertical : ¬(x₁ = x₂ ∧ y₁ = (curve a b).negY x₂ y₂) := by
              simpa only [WeierstrassCurve.Affine.negY, curve, zero_mul, sub_zero, eq_neg_iff_add_eq_zero] using vertical
            rw [WeierstrassCurve.Affine.Point.add_some notVertical]
            simp only [encode, add, ite_eq_right vertical,
              slope_exact a b x₁ y₁ x₂ y₂ onLeft.1 onRight.1 vertical]
            congr 1
            apply Prod.ext <;> simp only [WeierstrassCurve.Affine.addX, WeierstrassCurve.Affine.addY,
              WeierstrassCurve.Affine.negY, WeierstrassCurve.Affine.negAddY, curve] <;> ring

theorem tangent_denominator_nonzero (x y : F) (nonvertical : ¬(x = x ∧ y + y = 0)) : 2 * y ≠ 0 := by
  intro zero
  apply nonvertical
  exact ⟨rfl, by linear_combination zero⟩

theorem secant_denominator_nonzero (a b x₁ y₁ x₂ y₂ : F)
    (left : (curve a b).Equation x₁ y₁) (right : (curve a b).Equation x₂ y₂)
    (nonvertical : ¬(x₁ = x₂ ∧ y₁ + y₂ = 0)) (different : (x₁, y₁) ≠ (x₂, y₂)) : x₂ - x₁ ≠ 0 := by
  intro zero
  have sameX : x₁ = x₂ := (sub_eq_zero.mp zero).symm
  have sameY := nonvertical_same_x a b x₁ y₁ x₂ y₂ left right sameX nonvertical
  exact different (Prod.ext sameX sameY)

end Cryptopals.AffinePointArithmetic
