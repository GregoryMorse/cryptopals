import SchoofProjective
import AffinePointArithmetic

set_option autoImplicit false

/-! Connect the already-proved Jacobian coordinate formulas to the actual
short-Weierstrass group. Representation ignores the unused coordinates of
infinity, covering both host infinity encodings. No curve-membership or
denominator success certificate is supplied for a reached group update. -/
namespace Cryptopals.JacobianGroupArithmetic

open Cryptopals.AffinePointArithmetic

variable {F : Type*} [Field F] [DecidableEq F]

def Represents (a b : F) (coordinates : SchoofProjective.Point F) (point : (curve a b).Point) : Prop :=
  SchoofProjective.affine coordinates = encode point

def lift : Raw F → SchoofProjective.Point F
  | none => SchoofProjective.infinity
  | some (x, y) => ⟨x, y, 1⟩

theorem affine_lift (coordinates : Raw F) : SchoofProjective.affine (lift coordinates) = coordinates := by
  cases coordinates with
  | none => simp [lift, SchoofProjective.affine, SchoofProjective.infinity]
  | some pair => rcases pair with ⟨x, y⟩; simp [lift, SchoofProjective.affine]

theorem double_affine_program (a : F) (coordinates : SchoofProjective.Point F) (twoNonzero : (2 : F) ≠ 0) :
    SchoofProjective.affine (SchoofProjective.doubleHost a coordinates) =
      add a (SchoofProjective.affine coordinates) (SchoofProjective.affine coordinates) := by
  by_cases zZero : coordinates.z = 0
  · simp [SchoofProjective.doubleHost, SchoofProjective.affine, zZero, SchoofProjective.infinity, add]
  · by_cases yZero : coordinates.y = 0
    · simp [SchoofProjective.doubleHost, SchoofProjective.affine, zZero, yZero, SchoofProjective.infinity, add]
    · have ordinateNonzero : coordinates.y / coordinates.z ^ 3 ≠ 0 := div_ne_zero yZero (pow_ne_zero 3 zZero)
      have vertical : ¬(coordinates.x / coordinates.z ^ 2 = coordinates.x / coordinates.z ^ 2 ∧
          coordinates.y / coordinates.z ^ 3 + coordinates.y / coordinates.z ^ 3 = 0) := by
        intro opposite
        apply mul_ne_zero twoNonzero ordinateNonzero
        linear_combination opposite.2
      rw [SchoofProjective.doubleHost_affine_finite a coordinates zZero yZero twoNonzero]
      rw [show SchoofProjective.affine coordinates =
        some (coordinates.x / coordinates.z ^ 2, coordinates.y / coordinates.z ^ 3) by
          simp [SchoofProjective.affine, zZero], add, ite_eq_right vertical, slope, ite_eq_left rfl]
      dsimp only
      apply congrArg some
      apply Prod.ext <;> dsimp <;> ring

theorem double_group (a b : F) (coordinates : SchoofProjective.Point F) (point : (curve a b).Point)
    (twoNonzero : (2 : F) ≠ 0) (represents : Represents a b coordinates point) :
    Represents a b (SchoofProjective.doubleHost a coordinates) (point + point) := by
  rw [Represents, double_affine_program a coordinates twoNonzero, represents, encode_add]

theorem add_group (a b : F) (left right : SchoofProjective.Point F) (P Q : (curve a b).Point)
    (twoNonzero : (2 : F) ≠ 0) (leftRep : Represents a b left P) (rightRep : Represents a b right Q) :
    Represents a b (SchoofProjective.addHost a left right) (P + Q) := by
  by_cases leftZero : left.z = 0
  · have pointZero : P = 0 := by
      apply encode_injective a b
      rw [← leftRep]
      simp [SchoofProjective.affine, leftZero, encode_zero]
    rw [SchoofProjective.addHost_left_infinity a left right leftZero]
    simpa only [pointZero, zero_add] using rightRep
  · by_cases rightZero : right.z = 0
    · have pointZero : Q = 0 := by
        apply encode_injective a b
        rw [← rightRep]
        simp [SchoofProjective.affine, rightZero, encode_zero]
      rw [SchoofProjective.addHost_right_infinity a left right leftZero rightZero]
      simpa only [pointZero, add_zero] using leftRep
    · cases P with
      | zero => simp [Represents, SchoofProjective.affine, leftZero, encode] at leftRep
      | some x₁ y₁ onLeft =>
        cases Q with
        | zero => simp [Represents, SchoofProjective.affine, rightZero, encode] at rightRep
        | some x₂ y₂ onRight =>
          have leftPair : (left.x / left.z ^ 2, left.y / left.z ^ 3) = (x₁, y₁) := by
            simpa only [Represents, SchoofProjective.affine, leftZero, ↓reduceIte, encode, Option.some.injEq] using leftRep
          have rightPair : (right.x / right.z ^ 2, right.y / right.z ^ 3) = (x₂, y₂) := by
            simpa only [Represents, SchoofProjective.affine, rightZero, ↓reduceIte, encode, Option.some.injEq] using rightRep
          obtain ⟨leftX, leftY⟩ := Prod.mk.inj leftPair
          obtain ⟨rightX, rightY⟩ := Prod.mk.inj rightPair
          by_cases sameX : SchoofProjective.crossX left right = 0
          · have xEqual : x₁ = x₂ := by
              rw [← leftX, ← rightX]
              exact (SchoofProjective.crossX_zero_iff_affine_x_eq left right leftZero rightZero).1 sameX
            by_cases sameY : SchoofProjective.crossY left right = 0
            · have yEqual : y₁ = y₂ := by
                rw [← leftY, ← rightY]
                exact (SchoofProjective.crossY_zero_iff_affine_y_eq left right leftZero rightZero).1 sameY
              have pointEqual : (WeierstrassCurve.Affine.Point.some x₂ y₂ onRight : (curve a b).Point) =
                  .some x₁ y₁ onLeft := by
                cases xEqual
                cases yEqual
                rfl
              rw [SchoofProjective.addHost_equal a left right leftZero rightZero sameX sameY]
              rw [pointEqual]
              exact double_group a b left (.some x₁ y₁ onLeft) twoNonzero leftRep
            · have yDifferent : y₁ ≠ y₂ := by
                intro equal
                apply sameY
                apply (SchoofProjective.crossY_zero_iff_affine_y_eq left right leftZero rightZero).2
                rw [leftY, rightY, equal]
              have opposite := (equal_x_same_or_opposite a b x₁ y₁ x₂ y₂ onLeft.1 onRight.1 xEqual).resolve_left yDifferent
              change SchoofProjective.affine _ = _
              rw [SchoofProjective.addHost_opposite a left right leftZero rightZero sameX sameY, ← encode_add]
              simp only [encode, add, xEqual, opposite, and_self, ↓reduceIte]
          · have xDifferent : x₁ ≠ x₂ := by
              intro equal
              apply sameX
              apply (SchoofProjective.crossX_zero_iff_affine_x_eq left right leftZero rightZero).2
              rw [leftX, rightX, equal]
            have vertical : ¬(x₁ = x₂ ∧ y₁ + y₂ = 0) := fun claim => xDifferent claim.1
            have pairsDifferent : (x₁, y₁) ≠ (x₂, y₂) := fun claim => xDifferent (Prod.mk.inj claim).1
            change SchoofProjective.affine _ = _
            rw [SchoofProjective.addHost_affine_distinct a left right leftZero rightZero sameX,
              leftX, leftY, rightX, rightY, ← encode_add]
            simp only [encode, add, vertical, slope, pairsDifferent, ↓reduceIte, pow_two]

end Cryptopals.JacobianGroupArithmetic
