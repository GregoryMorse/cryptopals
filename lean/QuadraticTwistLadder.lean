import MontgomeryLadder
import QuadraticTwistCount

/-! Algebraic bridges between the Montgomery x-only ladder and the scaled
    short-Weierstrass quadratic twist. -/
namespace Cryptopals.QuadraticTwistLadder

open Cryptopals.MontgomeryLadder
open Cryptopals.QuadraticTwistCount

variable {K : Type*} [Field K]

def shortA (c : K) : K := 1 - 3 * c ^ 2
def shortB (c : K) : K := 2 * c ^ 3 - c

/-- Shifting the Montgomery coordinate by one third of its quadratic
    coefficient produces the host's monic short-Weierstrass cubic. -/
theorem shifted_rhs (c u : K) :
    (u + c) ^ 3 + shortA c * (u + c) + shortB c =
      rhs (3 * c) u := by
  unfold shortA shortB rhs
  ring

/-- The precise map used by the hosts takes a lift of the nonsquare-scaled
    Montgomery equation to a point of the conventional short twist. -/
theorem scaled_twist_equation (c d u v : K)
    (on_twist : v ^ 2 = d * rhs (3 * c) u) :
    (d * v) ^ 2 =
      (d * (u + c)) ^ 3 +
        (shortA c * d ^ 2) * (d * (u + c)) + shortB c * d ^ 3 := by
  rw [show (d * v) ^ 2 = d ^ 2 * v ^ 2 by ring, on_twist]
  rw [← shifted_rhs c u]
  ring

/-- The Montgomery doubling denominator is four times its cubic RHS,
    whether or not that RHS has a square root in the ground field. -/
theorem doubleXZ_denominator_rhs (a u : K) :
    (doubleXZ a (u, 1)).2 = 4 * rhs a u := by
  simp [doubleXZ, rhs]
  ring

/-- The tangent discriminant identity used by x-only doubling does not
    require the tangent y-coordinate to lie on the base curve. -/
theorem tangent_discriminant (a u : K) :
    (3 * u ^ 2 + 2 * a * u + 1) ^ 2 -
      (a + 2 * u) * (4 * rhs a u) = (u ^ 2 - 1) ^ 2 := by
  unfold rhs
  ring

theorem scaled_twist_tangent_slope (c d u v : K)
    (nonzero : d ≠ 0) (v_nonzero : v ≠ 0) (two_nonzero : (2 : K) ≠ 0) :
    (3 * (d * (u + c)) ^ 2 + shortA c * d ^ 2) / (2 * (d * v)) =
      d * (3 * u ^ 2 + 2 * (3 * c) * u + 1) / (2 * v) := by
  unfold shortA
  field_simp [nonzero, v_nonzero, two_nonzero]
  ring

/-- Decoding the tangent x-coordinate of the scaled twist yields exactly
    the x-only Montgomery doubling ratio for an off-curve point. -/
theorem scaled_twist_double_ratio (c d u v : K)
    (nonzero : d ≠ 0) (v_nonzero : v ≠ 0)
    (two_nonzero : (2 : K) ≠ 0)
    (on_twist : v ^ 2 = d * rhs (3 * c) u) :
    (((3 * (d * (u + c)) ^ 2 + shortA c * d ^ 2) /
        (2 * (d * v))) ^ 2 - 2 * (d * (u + c))) / d - c =
      (doubleXZ (3 * c) (u, 1)).1 /
        (doubleXZ (3 * c) (u, 1)).2 := by
  have rhs_nonzero : rhs (3 * c) u ≠ 0 := by
    intro h
    have zero_square : v ^ 2 = 0 := by rw [on_twist, h, mul_zero]
    exact (pow_ne_zero 2 v_nonzero) zero_square
  have four_nonzero : (4 : K) ≠ 0 := by
    have : (4 : K) = 2 ^ 2 := by ring
    rw [this]
    exact pow_ne_zero 2 two_nonzero
  have ratio : d / v ^ 2 = 1 / rhs (3 * c) u := by
    apply (div_eq_div_iff (pow_ne_zero 2 v_nonzero) rhs_nonzero).2
    simpa using on_twist.symm
  rw [scaled_twist_tangent_slope c d u v nonzero v_nonzero two_nonzero]
  have discr := tangent_discriminant (3 * c) u
  rw [doubleXZ_denominator_rhs, doubleXZ_affine]
  change ((d * (3 * u ^ 2 + 2 * (3 * c) * u + 1) / (2 * v)) ^ 2 -
      2 * (d * (u + c))) / d - c =
    (u ^ 2 - 1) ^ 2 / (4 * rhs (3 * c) u)
  calc
    ((d * (3 * u ^ 2 + 2 * (3 * c) * u + 1) / (2 * v)) ^ 2 -
        2 * (d * (u + c))) / d - c =
        (d / v ^ 2) * (3 * u ^ 2 + 2 * (3 * c) * u + 1) ^ 2 / 4 -
          (3 * c + 2 * u) := by
      field_simp [nonzero, v_nonzero, two_nonzero, four_nonzero]
      ring
    _ = (1 / rhs (3 * c) u) *
        (3 * u ^ 2 + 2 * (3 * c) * u + 1) ^ 2 / 4 -
          (3 * c + 2 * u) := by rw [ratio]
    _ = (u ^ 2 - 1) ^ 2 / (4 * rhs (3 * c) u) := by
      field_simp [rhs_nonzero, four_nonzero]
      linear_combination discr

def shortGroupX (a b : K) (point : (shortCurve a b).Point) : Option K :=
  match point with
  | .zero => none
  | .some x _ _ => some x

theorem shortGroupX_double_nonvertical [DecidableEq K] (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Nonsingular x y)
    (two_nonzero : (2 : K) ≠ 0) (y_nonzero : y ≠ 0) :
    shortGroupX a b
      ((WeierstrassCurve.Affine.Point.some x y point) +
        (WeierstrassCurve.Affine.Point.some x y point)) =
      some ((shortCurve a b).addX x x ((3 * x ^ 2 + a) / (2 * y))) := by
  have two_y_nonzero : (2 : K) * y ≠ 0 :=
    mul_ne_zero two_nonzero y_nonzero
  have hyneg : y ≠ -y := by
    intro equality
    apply two_y_nonzero
    calc
      (2 : K) * y = y - -y := by ring
      _ = 0 := sub_eq_zero.mpr equality
  have not_vertical : y ≠ (shortCurve a b).negY x y := by
    simpa [shortCurve, WeierstrassCurve.Affine.negY] using hyneg
  rw [WeierstrassCurve.Affine.Point.add_self_of_Y_ne not_vertical]
  simp only [shortGroupX]
  rw [WeierstrassCurve.Affine.slope_of_Y_ne rfl not_vertical]
  simp [shortCurve, WeierstrassCurve.Affine.negY,
    WeierstrassCurve.Affine.addX]
  ring

theorem shortGroupX_add_distinct [DecidableEq K] (a b x₁ y₁ x₂ y₂ : K)
    [(shortCurve a b).IsElliptic]
    (left : (shortCurve a b).Nonsingular x₁ y₁)
    (right : (shortCurve a b).Nonsingular x₂ y₂)
    (distinct : x₁ ≠ x₂) :
    shortGroupX a b
      ((WeierstrassCurve.Affine.Point.some x₁ y₁ left) +
        (WeierstrassCurve.Affine.Point.some x₂ y₂ right)) =
      some ((shortCurve a b).addX x₁ x₂
        ((y₁ - y₂) / (x₁ - x₂))) := by
  rw [WeierstrassCurve.Affine.Point.add_of_X_ne distinct]
  simp [shortGroupX, WeierstrassCurve.Affine.slope_of_X_ne distinct]

section ConstructedPoint
variable [Fintype K] [DecidableEq K]

/-- Build the actual Mathlib elliptic-group point corresponding to a
    Montgomery twist lift, including its nonsingularity evidence. -/
def scaledTwistPoint (c d u v : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (on_twist : v ^ 2 = d * rhs (3 * c) u) :
    (shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).Point :=
  .some (d * (u + c)) (d * v)
    ((shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr
        (scaled_twist_equation c d u v on_twist)))

end ConstructedPoint

/-- On a nonvertical twist point, the exact Montgomery projective doubling
    step and Mathlib group doubling have the same decoded u-coordinate. -/
theorem scaled_twist_double_groupX [DecidableEq K] (c d u v : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (nonzero : d ≠ 0) (v_nonzero : v ≠ 0)
    (two_nonzero : (2 : K) ≠ 0)
    (on_twist : v ^ 2 = d * rhs (3 * c) u)
    (point : (shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).Nonsingular
      (d * (u + c)) (d * v)) :
    (shortGroupX (shortA c * d ^ 2) (shortB c * d ^ 3)
      (WeierstrassCurve.Affine.Point.some _ _ point +
        WeierstrassCurve.Affine.Point.some _ _ point)).map
        (fun x => x / d - c) =
      projectiveX (doubleXZ (3 * c) (u, 1)) := by
  have group_double := shortGroupX_double_nonvertical
    (shortA c * d ^ 2) (shortB c * d ^ 3)
    (d * (u + c)) (d * v) point two_nonzero
    (mul_ne_zero nonzero v_nonzero)
  rw [group_double]
  simp only [Option.map_some]
  have add_x :
      (shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).addX
        (d * (u + c)) (d * (u + c))
        ((3 * (d * (u + c)) ^ 2 + shortA c * d ^ 2) /
          (2 * (d * v))) =
        ((3 * (d * (u + c)) ^ 2 + shortA c * d ^ 2) /
          (2 * (d * v))) ^ 2 - 2 * (d * (u + c)) := by
    simp [shortCurve, WeierstrassCurve.Affine.addX]
    ring
  rw [add_x]
  have rhs_nonzero : rhs (3 * c) u ≠ 0 := by
    intro h
    have zero_square : v ^ 2 = 0 := by rw [on_twist, h, mul_zero]
    exact (pow_ne_zero 2 v_nonzero) zero_square
  have denominator_nonzero : (doubleXZ (3 * c) (u, 1)).2 ≠ 0 := by
    rw [doubleXZ_denominator_rhs]
    exact mul_ne_zero (by
      have : (4 : K) = 2 ^ 2 := by ring
      rw [this]
      exact pow_ne_zero 2 two_nonzero) rhs_nonzero
  rw [projectiveX_finite _ _ denominator_nonzero]
  exact congrArg some (scaled_twist_double_ratio c d u v nonzero v_nonzero
    two_nonzero on_twist)

/-- A vertical twist tangent doubles to infinity, just as the projective
    Montgomery update has zero denominator. -/
theorem scaled_twist_double_vertical [DecidableEq K] (c d u : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (nonzero : d ≠ 0)
    (on_twist : (0 : K) ^ 2 = d * rhs (3 * c) u)
    (point : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) 0) :
    (shortGroupX (shortA c * d ^ 2) (shortB c * d ^ 3)
      (WeierstrassCurve.Affine.Point.some _ _ point +
        WeierstrassCurve.Affine.Point.some _ _ point)).map
          (fun x => x / d - c) =
      projectiveX (doubleXZ (3 * c) (u, 1)) := by
  have rhs_zero : rhs (3 * c) u = 0 := by
    have zero_product : d * rhs (3 * c) u = 0 := by
      rw [← on_twist]
      norm_num
    exact (mul_eq_zero.mp zero_product).resolve_left nonzero
  have denominator_zero : (doubleXZ (3 * c) (u, 1)).2 = 0 := by
    rw [doubleXZ_denominator_rhs, rhs_zero]
    ring
  have vertical : (0 : K) =
      (shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).negY
        (d * (u + c)) 0 := by
    simp [shortCurve, WeierstrassCurve.Affine.negY]
  rw [WeierstrassCurve.Affine.Point.add_self_of_Y_eq vertical]
  simp [shortGroupX, projectiveX, denominator_zero]

/-- Every finite point on the quadratic twist has a group-theoretically
    correct x-only doubling step, including vertical tangents. -/
theorem scaled_twist_double_groupX_all [DecidableEq K] (c d u v : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (on_twist : v ^ 2 = d * rhs (3 * c) u)
    (point : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v)) :
    (shortGroupX (shortA c * d ^ 2) (shortB c * d ^ 3)
      (WeierstrassCurve.Affine.Point.some _ _ point +
        WeierstrassCurve.Affine.Point.some _ _ point)).map
          (fun x => x / d - c) =
      projectiveX (doubleXZ (3 * c) (u, 1)) := by
  by_cases zero : v = 0
  · subst v
    have point_zero : (shortCurve (shortA c * d ^ 2)
        (shortB c * d ^ 3)).Nonsingular (d * (u + c)) 0 := by
      simpa only [mul_zero] using point
    simpa only [mul_zero] using
      (scaled_twist_double_vertical c d u nonzero on_twist point_zero)
  · exact scaled_twist_double_groupX c d u v nonzero zero
      two_nonzero on_twist point

def twistChordNumerator (a d u₁ v₁ u₂ v₂ : K) : K :=
  (v₂ - v₁) ^ 2 - d * (a + u₁ + u₂) * (u₂ - u₁) ^ 2

def twistAntiChordNumerator (a d u₁ v₁ u₂ v₂ : K) : K :=
  (v₂ + v₁) ^ 2 - d * (a + u₁ + u₂) * (u₂ - u₁) ^ 2

/-- The same differential-addition product identity holds on every
    nonsquare twist; both sides acquire the expected `d²` scale. -/
theorem twist_differential_add_product_identity
    (a d u₁ v₁ u₂ v₂ : K)
    (left_on : v₁ ^ 2 = d * rhs a u₁)
    (right_on : v₂ ^ 2 = d * rhs a u₂) :
    twistChordNumerator a d u₁ v₁ u₂ v₂ *
      twistAntiChordNumerator a d u₁ v₁ u₂ v₂ =
        d ^ 2 * (u₁ * u₂ - 1) ^ 2 * (u₂ - u₁) ^ 2 := by
  have algebra :
      twistChordNumerator a d u₁ v₁ u₂ v₂ *
        twistAntiChordNumerator a d u₁ v₁ u₂ v₂ =
      (v₁ ^ 2 + v₂ ^ 2 - d * (a + u₁ + u₂) * (u₂ - u₁) ^ 2) ^ 2 -
        4 * v₁ ^ 2 * v₂ ^ 2 := by
    unfold twistChordNumerator twistAntiChordNumerator
    ring
  rw [algebra, left_on, right_on]
  unfold rhs
  ring

/-- Given the decoded x-coordinate of `P−Q`, the host differential-addition
    ratio recovers the decoded x-coordinate of `P+Q` on the same twist. -/
theorem twist_differentialAddXZ_ratio_eq_chord
    (a d u₁ v₁ u₂ v₂ : K)
    (nonzero : d ≠ 0)
    (left_on : v₁ ^ 2 = d * rhs a u₁)
    (right_on : v₂ ^ 2 = d * rhs a u₂)
    (distinct : u₁ ≠ u₂)
    (anti_nonzero : twistAntiChordNumerator a d u₁ v₁ u₂ v₂ ≠ 0) :
    let differenceU := twistAntiChordNumerator a d u₁ v₁ u₂ v₂ /
      (d * (u₂ - u₁) ^ 2)
    (differentialAddXZ differenceU (u₁, 1) (u₂, 1)).1 /
      (differentialAddXZ differenceU (u₁, 1) (u₂, 1)).2 =
        twistChordNumerator a d u₁ v₁ u₂ v₂ /
          (d * (u₂ - u₁) ^ 2) := by
  have delta_nonzero : u₂ - u₁ ≠ 0 := sub_ne_zero.mpr distinct.symm
  have square_nonzero : (u₂ - u₁) ^ 2 ≠ 0 :=
    pow_ne_zero 2 delta_nonzero
  have denominator :
      (differentialAddXZ
        (twistAntiChordNumerator a d u₁ v₁ u₂ v₂ /
          (d * (u₂ - u₁) ^ 2))
        (u₁, 1) (u₂, 1)).2 =
          twistAntiChordNumerator a d u₁ v₁ u₂ v₂ / d := by
    simp only [differentialAddXZ]
    field_simp [nonzero, delta_nonzero, square_nonzero]
    ring
  have numerator :
      (differentialAddXZ
        (twistAntiChordNumerator a d u₁ v₁ u₂ v₂ /
          (d * (u₂ - u₁) ^ 2))
        (u₁, 1) (u₂, 1)).1 = (u₁ * u₂ - 1) ^ 2 := by
    simp [differentialAddXZ]
  dsimp
  rw [numerator, denominator]
  apply (div_eq_div_iff (div_ne_zero anti_nonzero nonzero)
    (mul_ne_zero nonzero square_nonzero)).2
  field_simp [nonzero]
  linear_combination -1 *
    twist_differential_add_product_identity a d u₁ v₁ u₂ v₂
      left_on right_on

theorem scaled_twist_addX_decodes_to_chord (c d u₁ v₁ u₂ v₂ : K)
    (nonzero : d ≠ 0) (distinct : u₁ ≠ u₂) :
    (shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).addX
        (d * (u₁ + c)) (d * (u₂ + c))
        ((d * v₁ - d * v₂) /
          (d * (u₁ + c) - d * (u₂ + c))) / d - c =
      twistChordNumerator (3 * c) d u₁ v₁ u₂ v₂ /
        (d * (u₂ - u₁) ^ 2) := by
  have delta_nonzero : u₂ - u₁ ≠ 0 := sub_ne_zero.mpr distinct.symm
  have shifted_delta_nonzero :
      d * (u₁ + c) - d * (u₂ + c) ≠ 0 := by
    intro h
    apply distinct
    apply (mul_left_cancel₀ nonzero)
    linear_combination h
  have slope :
      (d * v₁ - d * v₂) /
        (d * (u₁ + c) - d * (u₂ + c)) =
          (v₁ - v₂) / (u₁ - u₂) := by
    calc
      (d * v₁ - d * v₂) /
          (d * (u₁ + c) - d * (u₂ + c)) =
            (d * (v₁ - v₂)) / (d * (u₁ - u₂)) := by congr 1 <;> ring
      _ = (v₁ - v₂) / (u₁ - u₂) :=
        mul_div_mul_left _ _ nonzero
  have left_delta_nonzero : u₁ - u₂ ≠ 0 := sub_ne_zero.mpr distinct
  simp only [WeierstrassCurve.Affine.addX]
  dsimp [shortCurve, shortA, twistChordNumerator]
  rw [slope]
  field_simp [nonzero, delta_nonzero, left_delta_nonzero]
  ring

/-- The decoded Mathlib group sum on the scaled twist equals the chord
    expression used by differential addition. -/
theorem scaled_twist_groupX_add_distinct [DecidableEq K]
    (c d u₁ v₁ u₂ v₂ : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (nonzero : d ≠ 0) (distinct : u₁ ≠ u₂)
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₁ + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₂ + c)) (d * v₂)) :
    (shortGroupX (shortA c * d ^ 2) (shortB c * d ^ 3)
      (WeierstrassCurve.Affine.Point.some _ _ left +
        WeierstrassCurve.Affine.Point.some _ _ right)).map
        (fun x => x / d - c) =
      some (twistChordNumerator (3 * c) d u₁ v₁ u₂ v₂ /
        (d * (u₂ - u₁) ^ 2)) := by
  have distinct_scaled : d * (u₁ + c) ≠ d * (u₂ + c) := by
    intro equality
    apply distinct
    have shifted := mul_left_cancel₀ nonzero equality
    exact add_right_cancel shifted
  rw [shortGroupX_add_distinct _ _ _ _ _ _ left right distinct_scaled]
  simp only [Option.map_some]
  exact congrArg some
    (scaled_twist_addX_decodes_to_chord c d u₁ v₁ u₂ v₂
      nonzero distinct)

/-- The decoded x-coordinate of the actual group difference is the
    anti-chord parameter required by the host differential-addition step. -/
theorem scaled_twist_groupX_sub_distinct [DecidableEq K]
    (c d u₁ v₁ u₂ v₂ : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (nonzero : d ≠ 0) (distinct : u₁ ≠ u₂)
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₁ + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₂ + c)) (d * v₂)) :
    (shortGroupX (shortA c * d ^ 2) (shortB c * d ^ 3)
      (WeierstrassCurve.Affine.Point.some _ _ left -
        WeierstrassCurve.Affine.Point.some _ _ right)).map
        (fun x => x / d - c) =
      some (twistAntiChordNumerator (3 * c) d u₁ v₁ u₂ v₂ /
        (d * (u₂ - u₁) ^ 2)) := by
  have neg_right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₂ + c)) (d * (-v₂)) := by
    simpa [shortCurve, WeierstrassCurve.Affine.negY, mul_neg] using
      ((shortCurve (shortA c * d ^ 2)
        (shortB c * d ^ 3)).nonsingular_neg (d * (u₂ + c)) (d * v₂)).mpr
          right
  have addition := scaled_twist_groupX_add_distinct c d u₁ v₁ u₂ (-v₂)
    nonzero distinct left neg_right
  have anti_eq :
      twistChordNumerator (3 * c) d u₁ v₁ u₂ (-v₂) =
        twistAntiChordNumerator (3 * c) d u₁ v₁ u₂ v₂ := by
    unfold twistChordNumerator twistAntiChordNumerator
    ring
  rw [anti_eq] at addition
  rw [sub_eq_add_neg]
  rw [WeierstrassCurve.Affine.Point.neg_some]
  simpa only [shortCurve, WeierstrassCurve.Affine.negY, mul_neg,
    zero_mul, sub_zero] using addition

/-- For finite, distinct twist points whose difference has nonzero decoded
    x-coordinate, the exact host differential-addition step matches Mathlib
    group addition after the host's coordinate decoding. -/
theorem twist_differentialAddXZ_projectiveX_eq_groupX
    [DecidableEq K] (c d u₁ v₁ u₂ v₂ : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (nonzero : d ≠ 0)
    (left_on : v₁ ^ 2 = d * rhs (3 * c) u₁)
    (right_on : v₂ ^ 2 = d * rhs (3 * c) u₂)
    (distinct : u₁ ≠ u₂)
    (anti_nonzero :
      twistAntiChordNumerator (3 * c) d u₁ v₁ u₂ v₂ ≠ 0)
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₁ + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₂ + c)) (d * v₂)) :
    let differenceU := twistAntiChordNumerator (3 * c) d u₁ v₁ u₂ v₂ /
      (d * (u₂ - u₁) ^ 2)
    projectiveX (differentialAddXZ differenceU (u₁, 1) (u₂, 1)) =
      (shortGroupX (shortA c * d ^ 2) (shortB c * d ^ 3)
        (WeierstrassCurve.Affine.Point.some _ _ left +
          WeierstrassCurve.Affine.Point.some _ _ right)).map
          (fun x => x / d - c) := by
  dsimp only
  have delta_nonzero : u₂ - u₁ ≠ 0 := sub_ne_zero.mpr distinct.symm
  have opposite_delta_nonzero : u₁ - u₂ ≠ 0 := sub_ne_zero.mpr distinct
  have difference_nonzero :
      twistAntiChordNumerator (3 * c) d u₁ v₁ u₂ v₂ /
        (d * (u₂ - u₁) ^ 2) ≠ 0 :=
    div_ne_zero anti_nonzero
      (mul_ne_zero nonzero (pow_ne_zero 2 delta_nonzero))
  have denominator_nonzero :
      (differentialAddXZ
        (twistAntiChordNumerator (3 * c) d u₁ v₁ u₂ v₂ /
          (d * (u₂ - u₁) ^ 2)) (u₁, 1) (u₂, 1)).2 ≠ 0 := by
    simp [differentialAddXZ, difference_nonzero,
      opposite_delta_nonzero]
  rw [projectiveX_finite _ _ denominator_nonzero]
  rw [scaled_twist_groupX_add_distinct c d u₁ v₁ u₂ v₂
    nonzero distinct left right]
  exact congrArg some (twist_differentialAddXZ_ratio_eq_chord
    (3 * c) d u₁ v₁ u₂ v₂ nonzero left_on right_on
    distinct anti_nonzero)

/-- At the equal-u, opposite-point midpoint, both the group sum and the
    differential-addition update are at infinity. -/
theorem twist_differentialAddXZ_opposite_eq_groupX
    [DecidableEq K] (c d baseU u v₁ v₂ : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v₂))
    (opposite : v₁ = -v₂) :
    projectiveX (differentialAddXZ baseU (u, 1) (u, 1)) =
      (shortGroupX (shortA c * d ^ 2) (shortB c * d ^ 3)
        (WeierstrassCurve.Affine.Point.some _ _ left +
          WeierstrassCurve.Affine.Point.some _ _ right)).map
            (fun x => x / d - c) := by
  have neg_y : d * v₁ =
      (shortCurve (shortA c * d ^ 2)
        (shortB c * d ^ 3)).negY (d * (u + c)) (d * v₂) := by
    simp [shortCurve, WeierstrassCurve.Affine.negY, opposite]
  have denominator_zero :
      (differentialAddXZ baseU (u, 1) (u, 1)).2 = 0 := by
    simp [differentialAddXZ]
  rw [WeierstrassCurve.Affine.Point.add_of_Y_eq rfl neg_y]
  simp only [shortGroupX, Option.map_none]
  simp [projectiveX, denominator_zero]

/-- When the common coordinate is not a unit root, the midpoint update is
    also a nondegenerate projective representative of infinity. -/
theorem twist_opposite_projective_infinity_valid
    (baseU u : K) (not_unit_root : u ^ 2 ≠ 1) :
    (differentialAddXZ baseU (u, 1) (u, 1)).2 = 0 ∧
      (differentialAddXZ baseU (u, 1) (u, 1)).1 ≠ 0 := by
  exact differentialAddXZ_same_x_valid_infinity baseU
    u 1 u 1 u (by simp) (by simp) (by simp) (by simp)
      not_unit_root

end Cryptopals.QuadraticTwistLadder
