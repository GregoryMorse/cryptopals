import Mathlib.Algebra.Field.Basic
import Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point
import Mathlib.Tactic
import Mathlib.FieldTheory.Finite.Basic
import Mathlib.Data.Nat.Bitwise

/-! The projective `X:Z` updates used by Challenge 60's Python/C# Montgomery
    ladder. These algebraic facts are independent of the curve's field size. -/
namespace Cryptopals.MontgomeryLadder

variable {K : Type*} [Field K]

def rhs (a x : K) : K := x ^ 3 + a * x ^ 2 + x

def curve (a : K) : WeierstrassCurve.Affine K where
  a₁ := 0
  a₂ := a
  a₃ := 0
  a₄ := 1
  a₆ := 0

theorem curve_equation_iff (a x y : K) :
    (curve a).Equation x y ↔ y ^ 2 = rhs a x := by
  rw [WeierstrassCurve.Affine.equation_iff]
  simp [curve, rhs]

def groupX (a : K) (point : (curve a).Point) : Option K :=
  match point with
  | .zero => none
  | .some x _ _ => some x

theorem groupX_neg [DecidableEq K] (a : K) (P : (curve a).Point) :
    groupX a (-P) = groupX a P := by
  cases P with
  | zero => rfl
  | some x y proof => rfl

def projectiveX [DecidableEq K] (coords : K × K) : Option K :=
  if coords.2 = 0 then none else some (coords.1 / coords.2)

/-- The host returns a field element, encoding the point at infinity as zero.
    Its final exponentiation is Fermat inversion for finite points. -/
def hostProjectiveX [Fintype K] (coords : K × K) : K :=
  coords.1 * coords.2 ^ (Fintype.card K - 2)

theorem finite_field_pow_card_sub_two_eq_inv [Fintype K]
    (cardLarge : 2 < Fintype.card K) (z : K) (nonzero : z ≠ 0) :
    z ^ (Fintype.card K - 2) = z⁻¹ := by
  have exponent : Fintype.card K - 1 =
      (Fintype.card K - 2) + 1 := by omega
  have fermat := FiniteField.pow_card_sub_one_eq_one z nonzero
  rw [exponent, pow_succ] at fermat
  calc
    z ^ (Fintype.card K - 2) =
        z ^ (Fintype.card K - 2) * (z * z⁻¹) := by simp [nonzero]
    _ = (z ^ (Fintype.card K - 2) * z) * z⁻¹ := by ring
    _ = z⁻¹ := by rw [fermat]; simp

theorem hostProjectiveX_correct [Fintype K] [DecidableEq K]
    (cardLarge : 2 < Fintype.card K) (coords : K × K) :
    hostProjectiveX coords = (projectiveX coords).getD 0 := by
  rcases coords with ⟨x, z⟩
  by_cases nonzero : z = 0
  · have exponentNonzero : Fintype.card K - 2 ≠ 0 := by omega
    simp [hostProjectiveX, projectiveX, nonzero, exponentNonzero]
  · simp [hostProjectiveX, projectiveX, nonzero,
      finite_field_pow_card_sub_two_eq_inv cardLarge z nonzero,
      div_eq_mul_inv]

theorem projectiveX_finite [DecidableEq K] (x z : K) (finite : z ≠ 0) :
    projectiveX (x, z) = some (x / z) := by
  simp [projectiveX, finite]

theorem projectiveX_infinite [DecidableEq K] (x : K) :
    projectiveX (x, 0) = none := by
  simp [projectiveX]

theorem projectiveX_eq_some [DecidableEq K] (coords : K × K) (x : K)
    (represents : projectiveX coords = some x) :
    coords.2 ≠ 0 ∧ coords.1 / coords.2 = x := by
  by_cases finite : coords.2 = 0
  · simp [projectiveX, finite] at represents
  · constructor
    · exact finite
    · simpa only [projectiveX, ite_eq_right finite, Option.some.injEq] using represents

theorem groupX_add_distinct [DecidableEq K] (a x₁ y₁ x₂ y₂ : K)
    (left : (curve a).Nonsingular x₁ y₁)
    (right : (curve a).Nonsingular x₂ y₂)
    (distinct : x₁ ≠ x₂) :
    groupX a ((WeierstrassCurve.Affine.Point.some x₁ y₁ left) +
      (WeierstrassCurve.Affine.Point.some x₂ y₂ right)) =
      some ((curve a).addX x₁ x₂ ((y₁ - y₂) / (x₁ - x₂))) := by
  classical
  rw [WeierstrassCurve.Affine.Point.add_of_X_ne distinct]
  simp [groupX, WeierstrassCurve.Affine.slope_of_X_ne distinct]

def doubleXZ (a : K) (point : K × K) : K × K :=
  let x2 := point.1 * point.1
  let z2 := point.2 * point.2
  ((x2 - z2) ^ 2,
    4 * point.1 * point.2 * (x2 + a * point.1 * point.2 + z2))

def differentialAddXZ (baseX : K) (left right : K × K) : K × K :=
  ((left.1 * right.1 - left.2 * right.2) ^ 2,
    baseX * (left.1 * right.2 - left.2 * right.1) ^ 2)

theorem differentialAddXZ_comm (baseX : K) (left right : K × K) :
    differentialAddXZ baseX left right =
      differentialAddXZ baseX right left := by
  cases left with
  | mk x₁ z₁ =>
    cases right with
    | mk x₂ z₂ =>
      simp only [differentialAddXZ]
      apply Prod.ext <;> dsimp <;> ring

theorem doubleXZ_scales (a scale x z : K) :
    doubleXZ a (scale * x, scale * z) =
      ((scale ^ 4) * (doubleXZ a (x, z)).1,
        (scale ^ 4) * (doubleXZ a (x, z)).2) := by
  simp only [doubleXZ]
  apply Prod.ext <;> ring

theorem differentialAddXZ_scales
    (baseX leftScale rightScale x₁ z₁ x₂ z₂ : K) :
    differentialAddXZ baseX
      (leftScale * x₁, leftScale * z₁)
      (rightScale * x₂, rightScale * z₂) =
      (((leftScale * rightScale) ^ 2) *
          (differentialAddXZ baseX (x₁, z₁) (x₂, z₂)).1,
        ((leftScale * rightScale) ^ 2) *
          (differentialAddXZ baseX (x₁, z₁) (x₂, z₂)).2) := by
  simp only [differentialAddXZ]
  apply Prod.ext <;> ring

theorem ratio_scale (scale x z : K)
    (scaleNonzero : scale ≠ 0) :
    (scale * x) / (scale * z) = x / z :=
  mul_div_mul_left x z scaleNonzero

theorem doubleXZ_projective_ratio (a x z : K) (zNonzero : z ≠ 0) :
    (doubleXZ a (x, z)).1 / (doubleXZ a (x, z)).2 =
      (doubleXZ a (x / z, 1)).1 / (doubleXZ a (x / z, 1)).2 := by
  have hx : z * (x / z) = x := by field_simp [zNonzero]
  have scaled := doubleXZ_scales a z (x / z) 1
  simp only [hx, mul_one] at scaled
  rw [scaled]
  exact ratio_scale (z ^ 4) _ _ (pow_ne_zero 4 zNonzero)

theorem differentialAddXZ_projective_ratio
    (baseX x₁ z₁ x₂ z₂ : K) (leftFinite : z₁ ≠ 0) (rightFinite : z₂ ≠ 0) :
    (differentialAddXZ baseX (x₁, z₁) (x₂, z₂)).1 /
      (differentialAddXZ baseX (x₁, z₁) (x₂, z₂)).2 =
    (differentialAddXZ baseX (x₁ / z₁, 1) (x₂ / z₂, 1)).1 /
      (differentialAddXZ baseX (x₁ / z₁, 1) (x₂ / z₂, 1)).2 := by
  have hx₁ : z₁ * (x₁ / z₁) = x₁ := by field_simp [leftFinite]
  have hx₂ : z₂ * (x₂ / z₂) = x₂ := by field_simp [rightFinite]
  have scaled := differentialAddXZ_scales baseX z₁ z₂
    (x₁ / z₁) 1 (x₂ / z₂) 1
  simp only [hx₁, hx₂, mul_one] at scaled
  rw [scaled]
  exact ratio_scale ((z₁ * z₂) ^ 2) _ _
    (pow_ne_zero 2 (mul_ne_zero leftFinite rightFinite))

theorem doubleXZ_affine (a x : K) :
    doubleXZ a (x, 1) =
      ((x ^ 2 - 1) ^ 2, 4 * x * (x ^ 2 + a * x + 1)) := by
  simp only [doubleXZ]
  apply Prod.ext <;> ring

/-- Clearing denominators in the Montgomery tangent formula produces exactly
    the numerator and denominator computed by the projective doubling step. -/
theorem tangent_double_identity (a x y : K)
    (onCurve : y ^ 2 = rhs a x) :
    (3 * x ^ 2 + 2 * a * x + 1) ^ 2 -
      (a + 2 * x) * (2 * y) ^ 2 = (x ^ 2 - 1) ^ 2 := by
  rw [show (2 * y) ^ 2 = 4 * y ^ 2 by ring, onCurve]
  unfold rhs
  ring

theorem doubleXZ_denominator (a x y : K)
    (onCurve : y ^ 2 = rhs a x) :
    (doubleXZ a (x, 1)).2 = (2 * y) ^ 2 := by
  rw [doubleXZ_affine]
  dsimp
  rw [show (2 * y) ^ 2 = 4 * y ^ 2 by ring, onCurve]
  unfold rhs
  ring

theorem doubleXZ_finite_affine (a x y : K)
    (onCurve : y ^ 2 = rhs a x)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0) :
    (doubleXZ a (x, 1)).2 ≠ 0 := by
  rw [doubleXZ_denominator a x y onCurve]
  exact pow_ne_zero 2 (mul_ne_zero twoNonzero yNonzero)

/-- Away invariant the tangent's vertical case, the host's projective doubling
    ratio is the affine x-coordinate obtained invariant the tangent slope. -/
theorem doubleXZ_ratio_eq_tangent (a x y : K)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (onCurve : y ^ 2 = rhs a x) :
    (doubleXZ a (x, 1)).1 / (doubleXZ a (x, 1)).2 =
      ((3 * x ^ 2 + 2 * a * x + 1) / (2 * y)) ^ 2 - a - 2 * x := by
  have denominator := doubleXZ_denominator a x y onCurve
  have tangent := tangent_double_identity a x y onCurve
  have hy : (2 : K) * y ≠ 0 := mul_ne_zero twoNonzero yNonzero
  rw [denominator, doubleXZ_affine]
  field_simp [hy]
  linear_combination -tangent

theorem doubleXZ_ratio_eq_mathlib_addX (a x y : K)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (onCurve : y ^ 2 = rhs a x) :
    (doubleXZ a (x, 1)).1 / (doubleXZ a (x, 1)).2 =
      (curve a).addX x x ((3 * x ^ 2 + 2 * a * x + 1) / (2 * y)) := by
  rw [doubleXZ_ratio_eq_tangent a x y twoNonzero yNonzero onCurve]
  simp only [WeierstrassCurve.Affine.addX]
  dsimp [curve]
  ring

theorem groupX_double_nonvertical [DecidableEq K] (a x y : K)
    (point : (curve a).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0) :
    groupX a ((WeierstrassCurve.Affine.Point.some x y point) +
      (WeierstrassCurve.Affine.Point.some x y point)) =
      some ((curve a).addX x x
        ((3 * x ^ 2 + 2 * a * x + 1) / (2 * y))) := by
  have htwoY : (2 : K) * y ≠ 0 := mul_ne_zero twoNonzero yNonzero
  have hyneg : y ≠ -y := by
    intro h
    apply htwoY
    calc
      (2 : K) * y = y - -y := by ring
      _ = 0 := sub_eq_zero.mpr h
  have hy : y ≠ (curve a).negY x y := by
    simpa [curve, WeierstrassCurve.Affine.negY] using hyneg
  rw [WeierstrassCurve.Affine.Point.add_self_of_Y_ne hy]
  simp only [groupX]
  rw [WeierstrassCurve.Affine.slope_of_Y_ne rfl hy]
  simp [curve, WeierstrassCurve.Affine.negY,
    WeierstrassCurve.Affine.addX]
  ring

theorem doubleXZ_ratio_eq_groupX [DecidableEq K] (a x y : K)
    (point : (curve a).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0) :
    some ((doubleXZ a (x, 1)).1 / (doubleXZ a (x, 1)).2) =
      groupX a ((WeierstrassCurve.Affine.Point.some x y point) +
        (WeierstrassCurve.Affine.Point.some x y point)) := by
  have onCurve := (curve_equation_iff a x y).mp point.1
  rw [doubleXZ_ratio_eq_mathlib_addX a x y twoNonzero yNonzero onCurve]
  exact (groupX_double_nonvertical a x y point twoNonzero yNonzero).symm

theorem doubleXZ_projective_ratio_eq_groupX [DecidableEq K]
    (a x z affineX y : K) (zNonzero : z ≠ 0)
    (represents : x / z = affineX)
    (point : (curve a).Nonsingular affineX y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0) :
    some ((doubleXZ a (x, z)).1 / (doubleXZ a (x, z)).2) =
      groupX a ((WeierstrassCurve.Affine.Point.some affineX y point) +
        (WeierstrassCurve.Affine.Point.some affineX y point)) := by
  rw [doubleXZ_projective_ratio a x z zNonzero, represents]
  exact doubleXZ_ratio_eq_groupX a affineX y point twoNonzero yNonzero

theorem doubleXZ_projectiveX_eq_groupX_nonvertical [DecidableEq K]
    (a x z affineX y : K) (zNonzero : z ≠ 0)
    (represents : x / z = affineX)
    (point : (curve a).Nonsingular affineX y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0) :
    projectiveX (doubleXZ a (x, z)) =
      groupX a ((WeierstrassCurve.Affine.Point.some affineX y point) +
        (WeierstrassCurve.Affine.Point.some affineX y point)) := by
  have hx : z * (x / z) = x := by field_simp [zNonzero]
  have hxa : z * affineX = x := by rw [← represents]; exact hx
  have scaled := doubleXZ_scales a z affineX 1
  simp only [hxa, mul_one] at scaled
  have onCurve := (curve_equation_iff a affineX y).mp point.1
  have outputFinite : (doubleXZ a (x, z)).2 ≠ 0 := by
    rw [scaled]
    exact mul_ne_zero (pow_ne_zero 4 zNonzero)
      (doubleXZ_finite_affine a affineX y onCurve twoNonzero yNonzero)
  rw [projectiveX_finite _ _ outputFinite]
  exact doubleXZ_projective_ratio_eq_groupX a x z affineX y
    zNonzero represents point twoNonzero yNonzero

theorem doubleXZ_projectiveX_eq_groupX_vertical [DecidableEq K]
    (a x z affineX : K) (zNonzero : z ≠ 0)
    (represents : x / z = affineX)
    (point : (curve a).Nonsingular affineX 0) :
    projectiveX (doubleXZ a (x, z)) =
      groupX a ((WeierstrassCurve.Affine.Point.some affineX 0 point) +
        (WeierstrassCurve.Affine.Point.some affineX 0 point)) := by
  have hx : z * affineX = x := by
    rw [← represents]
    field_simp [zNonzero]
  have scaled := doubleXZ_scales a z affineX 1
  simp only [hx, mul_one] at scaled
  have onCurve := (curve_equation_iff a affineX 0).mp point.1
  have baseInfinite : (doubleXZ a (affineX, 1)).2 = 0 := by
    rw [doubleXZ_denominator a affineX 0 onCurve]
    norm_num
  have outputInfinite : (doubleXZ a (x, z)).2 = 0 := by
    rw [scaled, baseInfinite]
    simp
  have hy : (0 : K) = (curve a).negY affineX 0 := by
    simp [curve, WeierstrassCurve.Affine.negY]
  rw [WeierstrassCurve.Affine.Point.add_self_of_Y_eq hy]
  simp [projectiveX, groupX, outputInfinite]

theorem doubleXZ_infinite_preserved (a x : K) (xNonzero : x ≠ 0) :
    (doubleXZ a (x, 0)).2 = 0 ∧ (doubleXZ a (x, 0)).1 ≠ 0 := by
  constructor
  · simp [doubleXZ]
  · simp [doubleXZ, xNonzero]

theorem projectiveX_doubleXZ_infinity [DecidableEq K] (a x : K) :
    projectiveX (doubleXZ a (x, 0)) = none := by
  simp [projectiveX, doubleXZ]

theorem differentialAddXZ_infinite_left [DecidableEq K]
    (baseX infinityX x z : K)
    (baseNonzero : baseX ≠ 0) (infinityValid : infinityX ≠ 0)
    (finite : z ≠ 0) (represents : x / z = baseX) :
    projectiveX (differentialAddXZ baseX (infinityX, 0) (x, z)) =
      some baseX := by
  have hx : x = z * baseX := by
    rw [← represents]
    field_simp [finite]
  have denominatorNonzero :
      (differentialAddXZ baseX (infinityX, 0) (x, z)).2 ≠ 0 := by
    simp [differentialAddXZ, baseNonzero, infinityValid, finite]
  rw [projectiveX_finite _ _ denominatorNonzero]
  simp only [differentialAddXZ, zero_mul, sub_zero]
  rw [hx]
  field_simp [baseNonzero, infinityValid, finite]

theorem differentialAddXZ_infinite_right [DecidableEq K]
    (baseX x z infinityX : K)
    (baseNonzero : baseX ≠ 0) (finite : z ≠ 0)
    (infinityValid : infinityX ≠ 0) (represents : x / z = baseX) :
    projectiveX (differentialAddXZ baseX (x, z) (infinityX, 0)) =
      some baseX := by
  rw [differentialAddXZ_comm]
  exact differentialAddXZ_infinite_left baseX infinityX x z
    baseNonzero infinityValid finite represents

theorem differentialAddXZ_infinite_left_eq_groupX [DecidableEq K]
    (a baseX infinityX x z y : K)
    (baseNonzero : baseX ≠ 0) (infinityValid : infinityX ≠ 0)
    (finite : z ≠ 0) (represents : x / z = baseX)
    (point : (curve a).Nonsingular baseX y) :
    projectiveX (differentialAddXZ baseX (infinityX, 0) (x, z)) =
      groupX a (0 + WeierstrassCurve.Affine.Point.some baseX y point) := by
  rw [differentialAddXZ_infinite_left baseX infinityX x z
    baseNonzero infinityValid finite represents]
  rfl

theorem differentialAddXZ_infinite_right_eq_groupX [DecidableEq K]
    (a baseX x z infinityX y : K)
    (baseNonzero : baseX ≠ 0) (finite : z ≠ 0)
    (infinityValid : infinityX ≠ 0) (represents : x / z = baseX)
    (point : (curve a).Nonsingular baseX y) :
    projectiveX (differentialAddXZ baseX (x, z) (infinityX, 0)) =
      groupX a (WeierstrassCurve.Affine.Point.some baseX y point + 0) := by
  rw [differentialAddXZ_infinite_right baseX x z infinityX
    baseNonzero finite infinityValid represents]
  rfl

def chordNumerator (a x₁ y₁ x₂ y₂ : K) : K :=
  (y₂ - y₁) ^ 2 - (a + x₁ + x₂) * (x₂ - x₁) ^ 2

def antiChordNumerator (a x₁ y₁ x₂ y₂ : K) : K :=
  (y₂ + y₁) ^ 2 - (a + x₁ + x₂) * (x₂ - x₁) ^ 2

/-- For distinct affine x-coordinates, the x-coordinate of the actual group
    difference is the anti-chord ratio used by differential addition. -/
theorem groupX_sub_distinct [DecidableEq K]
    (a x₁ y₁ x₂ y₂ : K)
    (left : (curve a).Nonsingular x₁ y₁)
    (right : (curve a).Nonsingular x₂ y₂)
    (distinct : x₁ ≠ x₂) :
    groupX a ((WeierstrassCurve.Affine.Point.some x₁ y₁ left) -
      (WeierstrassCurve.Affine.Point.some x₂ y₂ right)) =
      some (antiChordNumerator a x₁ y₁ x₂ y₂ / (x₂ - x₁) ^ 2) := by
  rw [sub_eq_add_neg, WeierstrassCurve.Affine.Point.neg_some]
  have negRight : (curve a).Nonsingular x₂ (-y₂) := by
    simpa [curve, WeierstrassCurve.Affine.negY] using
      ((curve a).nonsingular_neg x₂ y₂).mpr right
  have negY_eq : (curve a).negY x₂ y₂ = -y₂ := by
    simp [curve, WeierstrassCurve.Affine.negY]
  simp only [negY_eq]
  rw [groupX_add_distinct a x₁ y₁ x₂ (-y₂) left negRight distinct]
  simp only [WeierstrassCurve.Affine.addX]
  dsimp [curve, antiChordNumerator]
  have delta : x₂ - x₁ ≠ 0 := sub_ne_zero.mpr distinct.symm
  field_simp [delta, sub_ne_zero.mpr distinct]
  ring_nf

/-- The two chord slopes, for `P+Q` and `P−Q`, satisfy the exact
    differential-addition product identity on a Montgomery curve. -/
theorem differential_add_product_identity
    (a x₁ y₁ x₂ y₂ : K)
    (leftOnCurve : y₁ ^ 2 = rhs a x₁)
    (rightOnCurve : y₂ ^ 2 = rhs a x₂) :
    chordNumerator a x₁ y₁ x₂ y₂ *
      antiChordNumerator a x₁ y₁ x₂ y₂ =
        (x₁ * x₂ - 1) ^ 2 * (x₂ - x₁) ^ 2 := by
  have algebra :
      chordNumerator a x₁ y₁ x₂ y₂ *
        antiChordNumerator a x₁ y₁ x₂ y₂ =
      (y₁ ^ 2 + y₂ ^ 2 -
        (a + x₁ + x₂) * (x₂ - x₁) ^ 2) ^ 2 -
        4 * y₁ ^ 2 * y₂ ^ 2 := by
    unfold chordNumerator antiChordNumerator
    ring
  rw [algebra, leftOnCurve, rightOnCurve]
  unfold rhs
  ring

theorem differentialAddXZ_denominator
    (a x₁ y₁ x₂ y₂ : K) (distinct : x₁ ≠ x₂) :
    (differentialAddXZ
      (antiChordNumerator a x₁ y₁ x₂ y₂ / (x₂ - x₁) ^ 2)
      (x₁, 1) (x₂, 1)).2 =
        antiChordNumerator a x₁ y₁ x₂ y₂ := by
  have deltaNonzero : x₂ - x₁ ≠ 0 := sub_ne_zero.mpr distinct.symm
  have squareNonzero : (x₂ - x₁) ^ 2 ≠ 0 := pow_ne_zero 2 deltaNonzero
  simp only [differentialAddXZ]
  field_simp [squareNonzero]
  ring

/-- For distinct affine points with a finite, nonzero difference coordinate,
    the host's differential-addition ratio is the chord x-coordinate of `P+Q`.
    The point-addition group law remains a separate refinement obligation. -/
theorem differentialAddXZ_ratio_eq_chord
    (a x₁ y₁ x₂ y₂ : K)
    (leftOnCurve : y₁ ^ 2 = rhs a x₁)
    (rightOnCurve : y₂ ^ 2 = rhs a x₂)
    (distinct : x₁ ≠ x₂)
    (antiNonzero : antiChordNumerator a x₁ y₁ x₂ y₂ ≠ 0) :
    let differenceX := antiChordNumerator a x₁ y₁ x₂ y₂ /
      (x₂ - x₁) ^ 2
    (differentialAddXZ differenceX (x₁, 1) (x₂, 1)).1 /
      (differentialAddXZ differenceX (x₁, 1) (x₂, 1)).2 =
        chordNumerator a x₁ y₁ x₂ y₂ / (x₂ - x₁) ^ 2 := by
  have deltaNonzero : x₂ - x₁ ≠ 0 := sub_ne_zero.mpr distinct.symm
  have squareNonzero : (x₂ - x₁) ^ 2 ≠ 0 := pow_ne_zero 2 deltaNonzero
  have denominator := differentialAddXZ_denominator a x₁ y₁ x₂ y₂ distinct
  have numerator :
      (differentialAddXZ
        (antiChordNumerator a x₁ y₁ x₂ y₂ / (x₂ - x₁) ^ 2)
        (x₁, 1) (x₂, 1)).1 = (x₁ * x₂ - 1) ^ 2 := by
    simp [differentialAddXZ]
  dsimp
  rw [numerator, denominator]
  apply (div_eq_div_iff antiNonzero squareNonzero).2
  exact (differential_add_product_identity a x₁ y₁ x₂ y₂
    leftOnCurve rightOnCurve).symm

theorem differentialAddXZ_ratio_eq_mathlib_addX
    (a x₁ y₁ x₂ y₂ : K)
    (leftOnCurve : y₁ ^ 2 = rhs a x₁)
    (rightOnCurve : y₂ ^ 2 = rhs a x₂)
    (distinct : x₁ ≠ x₂)
    (antiNonzero : antiChordNumerator a x₁ y₁ x₂ y₂ ≠ 0) :
    let differenceX := antiChordNumerator a x₁ y₁ x₂ y₂ /
      (x₂ - x₁) ^ 2
    (differentialAddXZ differenceX (x₁, 1) (x₂, 1)).1 /
      (differentialAddXZ differenceX (x₁, 1) (x₂, 1)).2 =
        (curve a).addX x₁ x₂ ((y₁ - y₂) / (x₁ - x₂)) := by
  dsimp only
  rw [differentialAddXZ_ratio_eq_chord a x₁ y₁ x₂ y₂
    leftOnCurve rightOnCurve distinct antiNonzero]
  have hd : x₂ - x₁ ≠ 0 := sub_ne_zero.mpr distinct.symm
  simp only [WeierstrassCurve.Affine.addX]
  dsimp [curve, chordNumerator]
  field_simp [hd, sub_ne_zero.mpr distinct]
  ring

theorem differentialAddXZ_ratio_eq_groupX [DecidableEq K]
    (a x₁ y₁ x₂ y₂ : K)
    (left : (curve a).Nonsingular x₁ y₁)
    (right : (curve a).Nonsingular x₂ y₂)
    (distinct : x₁ ≠ x₂)
    (antiNonzero : antiChordNumerator a x₁ y₁ x₂ y₂ ≠ 0) :
    let differenceX := antiChordNumerator a x₁ y₁ x₂ y₂ /
      (x₂ - x₁) ^ 2
    some ((differentialAddXZ differenceX (x₁, 1) (x₂, 1)).1 /
      (differentialAddXZ differenceX (x₁, 1) (x₂, 1)).2) =
      groupX a ((WeierstrassCurve.Affine.Point.some x₁ y₁ left) +
        (WeierstrassCurve.Affine.Point.some x₂ y₂ right)) := by
  have h₁ := (curve_equation_iff a x₁ y₁).mp left.1
  have h₂ := (curve_equation_iff a x₂ y₂).mp right.1
  dsimp only
  rw [differentialAddXZ_ratio_eq_mathlib_addX a x₁ y₁ x₂ y₂
    h₁ h₂ distinct antiNonzero]
  exact (groupX_add_distinct a x₁ y₁ x₂ y₂ left right distinct).symm

theorem differentialAddXZ_projective_ratio_eq_groupX [DecidableEq K]
    (a baseX X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ : K)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x₁) (rightRepresents : X₂ / Z₂ = x₂)
    (left : (curve a).Nonsingular x₁ y₁)
    (right : (curve a).Nonsingular x₂ y₂)
    (distinct : x₁ ≠ x₂)
    (antiNonzero : antiChordNumerator a x₁ y₁ x₂ y₂ ≠ 0)
    (difference : baseX = antiChordNumerator a x₁ y₁ x₂ y₂ /
      (x₂ - x₁) ^ 2) :
    some ((differentialAddXZ baseX (X₁, Z₁) (X₂, Z₂)).1 /
      (differentialAddXZ baseX (X₁, Z₁) (X₂, Z₂)).2) =
      groupX a ((WeierstrassCurve.Affine.Point.some x₁ y₁ left) +
        (WeierstrassCurve.Affine.Point.some x₂ y₂ right)) := by
  rw [differentialAddXZ_projective_ratio baseX X₁ Z₁ X₂ Z₂
    leftFinite rightFinite, leftRepresents, rightRepresents, difference]
  exact differentialAddXZ_ratio_eq_groupX a x₁ y₁ x₂ y₂
    left right distinct antiNonzero

theorem differentialAddXZ_projectiveX_eq_groupX [DecidableEq K]
    (a baseX X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ : K)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x₁) (rightRepresents : X₂ / Z₂ = x₂)
    (left : (curve a).Nonsingular x₁ y₁)
    (right : (curve a).Nonsingular x₂ y₂)
    (distinct : x₁ ≠ x₂)
    (antiNonzero : antiChordNumerator a x₁ y₁ x₂ y₂ ≠ 0)
    (difference : baseX = antiChordNumerator a x₁ y₁ x₂ y₂ /
      (x₂ - x₁) ^ 2) :
    projectiveX (differentialAddXZ baseX (X₁, Z₁) (X₂, Z₂)) =
      groupX a ((WeierstrassCurve.Affine.Point.some x₁ y₁ left) +
        (WeierstrassCurve.Affine.Point.some x₂ y₂ right)) := by
  have h₁ : Z₁ * x₁ = X₁ := by
    rw [← leftRepresents]
    field_simp [leftFinite]
  have h₂ : Z₂ * x₂ = X₂ := by
    rw [← rightRepresents]
    field_simp [rightFinite]
  have scaled := differentialAddXZ_scales baseX Z₁ Z₂ x₁ 1 x₂ 1
  simp only [h₁, h₂, mul_one] at scaled
  have affineFinite : (differentialAddXZ baseX (x₁, 1) (x₂, 1)).2 ≠ 0 := by
    rw [difference, differentialAddXZ_denominator a x₁ y₁ x₂ y₂ distinct]
    exact antiNonzero
  have outputFinite : (differentialAddXZ baseX (X₁, Z₁) (X₂, Z₂)).2 ≠ 0 := by
    rw [scaled]
    exact mul_ne_zero
      (pow_ne_zero 2 (mul_ne_zero leftFinite rightFinite)) affineFinite
  rw [projectiveX_finite _ _ outputFinite]
  exact differentialAddXZ_projective_ratio_eq_groupX a baseX
    X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ leftFinite rightFinite
    leftRepresents rightRepresents left right distinct antiNonzero difference

/-- In the ordinary distinct-x branch, the difference point itself supplies
    the differential-addition parameter. A nonzero base coordinate rules out
    an exceptional zero anti-chord numerator. -/
theorem differentialAddXZ_projectiveX_eq_groupX_of_difference [DecidableEq K]
    (a baseX X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ : K)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x₁) (rightRepresents : X₂ / Z₂ = x₂)
    (left : (curve a).Nonsingular x₁ y₁)
    (right : (curve a).Nonsingular x₂ y₂)
    (distinct : x₁ ≠ x₂) (baseNonzero : baseX ≠ 0)
    (difference : groupX a
      ((WeierstrassCurve.Affine.Point.some x₁ y₁ left) -
        (WeierstrassCurve.Affine.Point.some x₂ y₂ right)) = some baseX) :
    projectiveX (differentialAddXZ baseX (X₁, Z₁) (X₂, Z₂)) =
      groupX a ((WeierstrassCurve.Affine.Point.some x₁ y₁ left) +
        (WeierstrassCurve.Affine.Point.some x₂ y₂ right)) := by
  rw [groupX_sub_distinct a x₁ y₁ x₂ y₂ left right distinct] at difference
  have ratio : baseX = antiChordNumerator a x₁ y₁ x₂ y₂ /
      (x₂ - x₁) ^ 2 := by
    exact (Option.some.inj difference).symm
  have antiNonzero : antiChordNumerator a x₁ y₁ x₂ y₂ ≠ 0 := by
    intro zero
    apply baseNonzero
    rw [ratio, zero, zero_div]
  exact differentialAddXZ_projectiveX_eq_groupX a baseX
    X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ leftFinite rightFinite
    leftRepresents rightRepresents left right distinct antiNonzero ratio

/-- Equal finite x-coordinates produce a usable projective infinity whenever
    the common affine coordinate is not a root of `x² - 1`. -/
theorem differentialAddXZ_same_x_valid_infinity
    (baseX X₁ Z₁ X₂ Z₂ x : K)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x) (rightRepresents : X₂ / Z₂ = x)
    (notUnitRoot : x ^ 2 ≠ 1) :
    (differentialAddXZ baseX (X₁, Z₁) (X₂, Z₂)).2 = 0 ∧
      (differentialAddXZ baseX (X₁, Z₁) (X₂, Z₂)).1 ≠ 0 := by
  have leftX : X₁ = Z₁ * x := by
    rw [← leftRepresents]
    field_simp [leftFinite]
  have rightX : X₂ = Z₂ * x := by
    rw [← rightRepresents]
    field_simp [rightFinite]
  constructor
  · change baseX * (X₁ * Z₂ - Z₁ * X₂) ^ 2 = 0
    rw [leftX, rightX]
    have cross : Z₁ * x * Z₂ - Z₁ * (Z₂ * x) = 0 := by ring
    rw [cross]
    simp
  · have nonzero : Z₁ * Z₂ * (x ^ 2 - 1) ≠ 0 :=
      mul_ne_zero (mul_ne_zero leftFinite rightFinite)
        (sub_ne_zero.mpr notUnitRoot)
    have numerator : X₁ * X₂ - Z₁ * Z₂ =
        Z₁ * Z₂ * (x ^ 2 - 1) := by
      rw [leftX, rightX]
      ring
    simpa only [differentialAddXZ, numerator] using
      pow_ne_zero 2 nonzero

theorem differentialAddXZ_distinct_valid_finite
    (baseX X₁ Z₁ X₂ Z₂ x₁ x₂ : K)
    (baseNonzero : baseX ≠ 0)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x₁) (rightRepresents : X₂ / Z₂ = x₂)
    (distinct : x₁ ≠ x₂) :
    (differentialAddXZ baseX (X₁, Z₁) (X₂, Z₂)).2 ≠ 0 := by
  have crossNonzero : X₁ * Z₂ - Z₁ * X₂ ≠ 0 := by
    intro zero
    have cross : X₁ * Z₂ = X₂ * Z₁ := by
      linear_combination zero
    have sameRatio : X₁ / Z₁ = X₂ / Z₂ :=
      (div_eq_div_iff leftFinite rightFinite).mpr cross
    exact distinct (leftRepresents.symm.trans (sameRatio.trans rightRepresents))
  simp [differentialAddXZ, baseNonzero, crossNonzero]

theorem differentialAddXZ_same_x_eq_groupX [DecidableEq K]
    (a baseX X₁ Z₁ X₂ Z₂ x y₁ y₂ : K)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x) (rightRepresents : X₂ / Z₂ = x)
    (left : (curve a).Nonsingular x y₁)
    (right : (curve a).Nonsingular x y₂)
    (opposite : y₁ = (curve a).negY x y₂) :
    projectiveX (differentialAddXZ baseX (X₁, Z₁) (X₂, Z₂)) =
      groupX a ((WeierstrassCurve.Affine.Point.some x y₁ left) +
        (WeierstrassCurve.Affine.Point.some x y₂ right)) := by
  have sameRatio : X₁ / Z₁ = X₂ / Z₂ := leftRepresents.trans rightRepresents.symm
  have cross : X₁ * Z₂ = X₂ * Z₁ :=
    (div_eq_div_iff leftFinite rightFinite).mp sameRatio
  have denominatorZero :
      (differentialAddXZ baseX (X₁, Z₁) (X₂, Z₂)).2 = 0 := by
    simp [differentialAddXZ, show X₁ * Z₂ - Z₁ * X₂ = 0 by linear_combination cross]
  rw [WeierstrassCurve.Affine.Point.add_of_Y_eq rfl opposite]
  simp [projectiveX, groupX, denominatorZero]

/-- The host swaps before the two arithmetic updates and swaps back after
    them. The two branches below make its intended scalar schedule explicit. -/
def ladderStepHost (a baseX : K) (bit : Bool)
    (state : (K × K) × (K × K)) : (K × K) × (K × K) :=
  let swapped := if bit then (state.2, state.1) else state
  let added := differentialAddXZ baseX swapped.1 swapped.2
  let doubled := doubleXZ a swapped.1
  let next := (doubled, added)
  if bit then (next.2, next.1) else next

theorem ladderStepHost_branches (a baseX : K) (bit : Bool)
    (left right : K × K) :
    ladderStepHost a baseX bit (left, right) =
      if bit then
        (differentialAddXZ baseX right left, doubleXZ a right)
      else
        (doubleXZ a left, differentialAddXZ baseX left right) := by
  cases bit <;> rfl

def bitValue (bit : Bool) : Nat := if bit then 1 else 0

def extendPrefix (acc : Nat) (bit : Bool) : Nat :=
  2 * acc + bitValue bit

def abstractStep {G : Type*} [AddCommMonoid G] (bit : Bool)
    (state : G × G) : G × G :=
  if bit then (state.1 + state.2, state.2 + state.2)
  else (state.1 + state.1, state.1 + state.2)

theorem abstractStep_tracks_prefix {G : Type*} [AddCommMonoid G]
    (point : G) (acc : Nat) (bit : Bool) :
    abstractStep bit (acc • point, (acc + 1) • point) =
      (extendPrefix acc bit • point,
        (extendPrefix acc bit + 1) • point) := by
  cases bit <;> simp [abstractStep, extendPrefix, bitValue,
    two_mul, add_nsmul] <;> abel_nf
  all_goals simp

/-- One exact projective ladder step refines the affine group schedule when
    both inputs are finite, distinct, and nonvertical. The x-coordinate of
    their *group difference* supplies the host's fixed differential parameter. -/
theorem ladderStepHost_regular [DecidableEq K]
    (a baseX X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ : K) (bit : Bool)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x₁) (rightRepresents : X₂ / Z₂ = x₂)
    (left : (curve a).Nonsingular x₁ y₁)
    (right : (curve a).Nonsingular x₂ y₂)
    (distinct : x₁ ≠ x₂) (twoNonzero : (2 : K) ≠ 0)
    (leftNonvertical : y₁ ≠ 0) (rightNonvertical : y₂ ≠ 0)
    (baseNonzero : baseX ≠ 0)
    (difference : groupX a
      ((WeierstrassCurve.Affine.Point.some x₁ y₁ left) -
        (WeierstrassCurve.Affine.Point.some x₂ y₂ right)) = some baseX) :
    let P : (curve a).Point := .some x₁ y₁ left
    let Q : (curve a).Point := .some x₂ y₂ right
    let coordinates := ladderStepHost a baseX bit ((X₁, Z₁), (X₂, Z₂))
    let points := abstractStep bit (P, Q)
    projectiveX coordinates.1 = groupX a points.1 ∧
      projectiveX coordinates.2 = groupX a points.2 := by
  have swappedDifference : groupX a
      ((WeierstrassCurve.Affine.Point.some x₂ y₂ right) -
        (WeierstrassCurve.Affine.Point.some x₁ y₁ left)) = some baseX := by
    calc
      groupX a ((WeierstrassCurve.Affine.Point.some x₂ y₂ right) -
        (WeierstrassCurve.Affine.Point.some x₁ y₁ left)) =
          groupX a (-((WeierstrassCurve.Affine.Point.some x₁ y₁ left) -
            (WeierstrassCurve.Affine.Point.some x₂ y₂ right))) := by rw [neg_sub]
      _ = groupX a ((WeierstrassCurve.Affine.Point.some x₁ y₁ left) -
            (WeierstrassCurve.Affine.Point.some x₂ y₂ right)) := groupX_neg _ _
      _ = some baseX := difference
  cases bit with
  | false =>
      simp only [ladderStepHost_branches, abstractStep]
      constructor
      · exact doubleXZ_projectiveX_eq_groupX_nonvertical
          a X₁ Z₁ x₁ y₁ leftFinite leftRepresents left twoNonzero leftNonvertical
      · exact differentialAddXZ_projectiveX_eq_groupX_of_difference
          a baseX X₁ Z₁ X₂ Z₂ x₁ y₁ x₂ y₂ leftFinite rightFinite
          leftRepresents rightRepresents left right distinct baseNonzero difference
  | true =>
      simp only [ladderStepHost_branches, abstractStep, ite_true]
      constructor
      · have h := differentialAddXZ_projectiveX_eq_groupX_of_difference
          a baseX X₂ Z₂ X₁ Z₁ x₂ y₂ x₁ y₁ rightFinite leftFinite
          rightRepresents leftRepresents right left distinct.symm baseNonzero
          swappedDifference
        simpa only [add_comm (WeierstrassCurve.Affine.Point.some x₂ y₂ right)
          (WeierstrassCurve.Affine.Point.some x₁ y₁ left)] using h
      · exact doubleXZ_projectiveX_eq_groupX_nonvertical
          a X₂ Z₂ x₂ y₂ rightFinite rightRepresents right twoNonzero rightNonvertical

/-- The adjacent-pair midpoint has equal x-coordinates and opposite affine
    signs. Differential addition then yields infinity, while the other pair
    doubles normally. Both host branches preserve the group x-coordinates. -/
theorem ladderStepHost_opposite [DecidableEq K]
    (a baseX X₁ Z₁ X₂ Z₂ x y₁ y₂ : K) (bit : Bool)
    (leftFinite : Z₁ ≠ 0) (rightFinite : Z₂ ≠ 0)
    (leftRepresents : X₁ / Z₁ = x) (rightRepresents : X₂ / Z₂ = x)
    (left : (curve a).Nonsingular x y₁)
    (right : (curve a).Nonsingular x y₂)
    (opposite : y₁ = (curve a).negY x y₂)
    (twoNonzero : (2 : K) ≠ 0)
    (leftNonvertical : y₁ ≠ 0) (rightNonvertical : y₂ ≠ 0) :
    let coordinates := ladderStepHost a baseX bit ((X₁, Z₁), (X₂, Z₂))
    let points := abstractStep bit
      (WeierstrassCurve.Affine.Point.some x y₁ left,
        WeierstrassCurve.Affine.Point.some x y₂ right)
    projectiveX coordinates.1 = groupX a points.1 ∧
      projectiveX coordinates.2 = groupX a points.2 := by
  cases bit with
  | false =>
      simp only [ladderStepHost_branches, abstractStep]
      constructor
      · exact doubleXZ_projectiveX_eq_groupX_nonvertical a X₁ Z₁
          x y₁ leftFinite leftRepresents left twoNonzero leftNonvertical
      · exact differentialAddXZ_same_x_eq_groupX a baseX
          X₁ Z₁ X₂ Z₂ x y₁ y₂ leftFinite rightFinite
          leftRepresents rightRepresents left right opposite
  | true =>
      simp only [ladderStepHost_branches, abstractStep, ite_true]
      constructor
      · simpa only [add_comm
          (WeierstrassCurve.Affine.Point.some x y₂ right)
          (WeierstrassCurve.Affine.Point.some x y₁ left)] using
          differentialAddXZ_same_x_eq_groupX a baseX
            X₂ Z₂ X₁ Z₁ x y₂ y₁ rightFinite leftFinite
            rightRepresents leftRepresents right left (by
              simpa only [WeierstrassCurve.Affine.negY_negY] using
                congrArg ((curve a).negY x) opposite.symm)
      · exact doubleXZ_projectiveX_eq_groupX_nonvertical a X₂ Z₂
          x y₂ rightFinite rightRepresents right twoNonzero rightNonvertical

/-- A rescaled nonzero projective infinity and a finite base-coordinate point
    refine the group update on either bit, including a vertical tangent. -/
theorem ladderStepHost_infinity_left_scaled [DecidableEq K]
    (a baseX infinityX X Z y : K) (bit : Bool)
    (base : (curve a).Nonsingular baseX y)
    (infinityValid : infinityX ≠ 0)
    (finite : Z ≠ 0) (represents : X / Z = baseX)
    (baseNonzero : baseX ≠ 0) (twoNonzero : (2 : K) ≠ 0) :
    let P : (curve a).Point := .some baseX y base
    let coordinates := ladderStepHost a baseX bit ((infinityX, 0), (X, Z))
    let points := abstractStep bit (0, P)
    projectiveX coordinates.1 = groupX a points.1 ∧
      projectiveX coordinates.2 = groupX a points.2 := by
  cases bit with
  | false =>
      simp only [ladderStepHost_branches, abstractStep,
        Bool.false_eq_true, ite_false, zero_add]
      constructor
      · exact projectiveX_doubleXZ_infinity a infinityX
      · simpa only [zero_add] using
          differentialAddXZ_infinite_left_eq_groupX
            a baseX infinityX X Z y baseNonzero infinityValid finite represents base
  | true =>
      simp only [ladderStepHost_branches, abstractStep, ite_true, zero_add]
      constructor
      · simpa only [add_zero] using
          differentialAddXZ_infinite_right_eq_groupX
            a baseX X Z infinityX y baseNonzero finite infinityValid represents base
      · by_cases vertical : y = 0
        · subst y
          exact doubleXZ_projectiveX_eq_groupX_vertical
            a X Z baseX finite represents base
        · exact doubleXZ_projectiveX_eq_groupX_nonvertical
            a X Z baseX y finite represents base
              twoNonzero vertical

/-- The dual state `(P, 0)` arises just before the subgroup wraps. A valid
    scaled infinity on the right also refines both branches of the host step. -/
theorem ladderStepHost_infinity_right_scaled [DecidableEq K]
    (a baseX X Z infinityX y : K) (bit : Bool)
    (base : (curve a).Nonsingular baseX y)
    (finite : Z ≠ 0) (represents : X / Z = baseX)
    (infinityValid : infinityX ≠ 0)
    (baseNonzero : baseX ≠ 0) (twoNonzero : (2 : K) ≠ 0) :
    let P : (curve a).Point := .some baseX y base
    let coordinates := ladderStepHost a baseX bit ((X, Z), (infinityX, 0))
    let points := abstractStep bit (P, 0)
    projectiveX coordinates.1 = groupX a points.1 ∧
      projectiveX coordinates.2 = groupX a points.2 := by
  cases bit with
  | false =>
      simp only [ladderStepHost_branches, abstractStep,
        Bool.false_eq_true, ite_false, add_zero]
      constructor
      · by_cases vertical : y = 0
        · subst y
          exact doubleXZ_projectiveX_eq_groupX_vertical
            a X Z baseX finite represents base
        · exact doubleXZ_projectiveX_eq_groupX_nonvertical
            a X Z baseX y finite represents base twoNonzero vertical
      · exact differentialAddXZ_infinite_right_eq_groupX
          a baseX X Z infinityX y baseNonzero finite infinityValid
          represents base
  | true =>
      simp only [ladderStepHost_branches, abstractStep, ite_true, add_zero]
      constructor
      · simpa only [add_zero, zero_add] using
          differentialAddXZ_infinite_left_eq_groupX
            a baseX infinityX X Z y baseNonzero infinityValid
            finite represents base
      · exact projectiveX_doubleXZ_infinity a infinityX

/-- The infinity/base state remains correct after any number of leading zero
    bits: the finite projective pair may be rescaled, but either next-bit
    branch still refines the group step, including a vertical tangent. -/
theorem ladderStepHost_infinity_left [DecidableEq K]
    (a baseX X Z y : K) (bit : Bool)
    (base : (curve a).Nonsingular baseX y)
    (finite : Z ≠ 0) (represents : X / Z = baseX)
    (baseNonzero : baseX ≠ 0) (twoNonzero : (2 : K) ≠ 0) :
    let P : (curve a).Point := .some baseX y base
    let coordinates := ladderStepHost a baseX bit ((1, 0), (X, Z))
    let points := abstractStep bit (0, P)
    projectiveX coordinates.1 = groupX a points.1 ∧
      projectiveX coordinates.2 = groupX a points.2 :=
  ladderStepHost_infinity_left_scaled a baseX 1 X Z y bit base
    one_ne_zero finite represents baseNonzero twoNonzero

/-- The literal initial host state is the normalized special case. -/
theorem ladderStepHost_initial [DecidableEq K]
    (a baseX y : K) (bit : Bool)
    (base : (curve a).Nonsingular baseX y)
    (baseNonzero : baseX ≠ 0) (twoNonzero : (2 : K) ≠ 0) :
    let P : (curve a).Point := .some baseX y base
    let coordinates := ladderStepHost a baseX bit ((1, 0), (baseX, 1))
    let points := abstractStep bit (0, P)
    projectiveX coordinates.1 = groupX a points.1 ∧
      projectiveX coordinates.2 = groupX a points.2 :=
  ladderStepHost_infinity_left a baseX baseX 1 y bit base
    one_ne_zero (by simp) baseNonzero twoNonzero

theorem abstractLadder_tracks_bits {G : Type*} [AddCommMonoid G]
    (point : G) (bits : List Bool) :
    bits.foldl (fun state bit => abstractStep bit state) (0, point) =
      ((bits.foldl extendPrefix 0) • point,
        (bits.foldl extendPrefix 0 + 1) • point) := by
  have invariant (acc : Nat) (remaining : List Bool) :
      remaining.foldl (fun state bit => abstractStep bit state)
        (acc • point, (acc + 1) • point) =
      ((remaining.foldl extendPrefix acc) • point,
        (remaining.foldl extendPrefix acc + 1) • point) := by
    induction remaining generalizing acc with
    | nil => rfl
    | cons bit rest ih =>
        simp only [List.foldl_cons]
        rw [abstractStep_tracks_prefix]
        exact ih (extendPrefix acc bit)
  simpa using invariant 0 bits

theorem lowBits_step (value width : Nat) :
    value % (2 ^ (width + 1)) =
      value % (2 ^ width) +
        (if value.testBit width then 2 ^ width else 0) := by
  rw [Nat.mod_pow_succ, Nat.testBit_eq_decide_div_mod_eq]
  rcases Nat.mod_two_eq_zero_or_one (value / 2 ^ width) with zero | one
  · simp [zero]
  · simp [one]

def msbBits (value width : Nat) : List Bool :=
  (List.range width).reverse.map value.testBit

theorem msbBits_succ (value width : Nat) :
    msbBits value (width + 1) =
      value.testBit width :: msbBits value width := by
  simp [msbBits, List.range_succ]

theorem decode_msbBits_from (value width acc : Nat) :
    (msbBits value width).foldl extendPrefix acc =
      acc * 2 ^ width + value % 2 ^ width := by
  induction width generalizing acc with
  | zero => simp [msbBits, Nat.mod_one]
  | succ width ih =>
      rw [msbBits_succ]
      simp only [List.foldl_cons]
      rw [ih (extendPrefix acc (value.testBit width)), lowBits_step]
      cases bit : value.testBit width <;>
        simp [extendPrefix, bitValue, pow_succ] <;> ring

theorem decode_msbBits (value width : Nat) :
    (msbBits value width).foldl extendPrefix 0 = value % 2 ^ width := by
  simpa using decode_msbBits_from value width 0

theorem decode_msbBits_of_lt (value width : Nat)
    (bounded : value < 2 ^ width) :
    (msbBits value width).foldl extendPrefix 0 = value := by
  rw [decode_msbBits, Nat.mod_eq_of_lt bounded]

theorem abstractLadder_fixedWidth {G : Type*} [AddCommMonoid G]
    (point : G) (value width : Nat) (bounded : value < 2 ^ width) :
    (msbBits value width).foldl (fun state bit => abstractStep bit state)
      (0, point) = (value • point, (value + 1) • point) := by
  rw [abstractLadder_tracks_bits, decode_msbBits_of_lt value width bounded]

/-- Executable field-state model of the Python/C# fixed-width loop. The state
    stores the two projective pairs in the same order as the host variables. -/
def hostLadderState (a baseX : K) (scalar width : Nat) :
    (K × K) × (K × K) :=
  (msbBits scalar width).foldl
    (fun state bit => ladderStepHost a baseX bit state)
    ((1, 0), (baseX, 1))

def hostLadderX [Fintype K] (a baseX : K) (scalar width : Nat) : K :=
  hostProjectiveX (hostLadderState a baseX scalar width).1

theorem msbBits_zero (width : Nat) :
    msbBits 0 width = List.replicate width false := by
  induction width with
  | zero => rfl
  | succ width ih =>
      rw [msbBits_succ, ih]
      simp [List.replicate_succ]

theorem msbBits_one (width : Nat) :
    msbBits 1 (width + 1) = List.replicate width false ++ [true] := by
  induction width with
  | zero => rfl
  | succ width ih =>
      rw [msbBits_succ, ih]
      have highBit : Nat.testBit 1 (width + 1) = false :=
        Nat.testBit_eq_false_of_lt
          (Nat.one_lt_pow (Nat.succ_ne_zero width) (by decide))
      simp [List.replicate_succ, highBit]

theorem all_false_steps_keep_infinity (a baseX : K)
    (bits : List Bool) (right : K × K)
    (allFalse : ∀ bit ∈ bits, bit = false) :
    (bits.foldl (fun state bit => ladderStepHost a baseX bit state)
      ((1, 0), right)).1 = (1, 0) := by
  induction bits generalizing right with
  | nil => rfl
  | cons bit rest ih =>
      have bitFalse : bit = false := allFalse bit (by simp)
      subst bit
      simp only [List.foldl_cons]
      have first : (ladderStepHost a baseX false ((1, 0), right)).1 =
          (1, 0) := by simp [ladderStepHost_branches, doubleXZ]
      rw [show ladderStepHost a baseX false ((1, 0), right) =
          ((1, 0), (ladderStepHost a baseX false ((1, 0), right)).2) by
            exact Prod.ext first rfl]
      apply ih
      intro b hb
      exact allFalse b (by simp [hb])

/-- A run of leading zero bits keeps a valid infinity/base pair, even though
    the finite projective pair is rescaled after each differential addition. -/
theorem false_prefix_keeps_base [DecidableEq K]
    (a baseX : K) (baseNonzero : baseX ≠ 0)
    (count : Nat) (right : K × K)
    (finite : right.2 ≠ 0) (represents : right.1 / right.2 = baseX) :
    let result := (List.replicate count false).foldl
      (fun state bit => ladderStepHost a baseX bit state) ((1, 0), right)
    result.1 = (1, 0) ∧ result.2.2 ≠ 0 ∧
      result.2.1 / result.2.2 = baseX := by
  induction count generalizing right with
  | zero =>
      simp only [List.replicate_zero, List.foldl_nil]
      exact ⟨trivial, finite, represents⟩
  | succ count ih =>
      simp only [List.replicate_succ, List.foldl_cons]
      have step : ladderStepHost a baseX false ((1, 0), right) =
          ((1, 0), differentialAddXZ baseX (1, 0) right) := by
        simp [ladderStepHost_branches, doubleXZ]
      rw [step]
      have output := differentialAddXZ_infinite_left
        baseX 1 right.1 right.2 baseNonzero one_ne_zero finite represents
      obtain ⟨nextFinite, nextRepresents⟩ :=
        projectiveX_eq_some _ baseX output
      exact ih _ nextFinite nextRepresents

theorem hostLadderState_zero_valid [DecidableEq K]
    (a baseX : K) (baseNonzero : baseX ≠ 0) (width : Nat) :
    let result := hostLadderState a baseX 0 width
    result.1 = (1, 0) ∧ result.2.2 ≠ 0 ∧
      result.2.1 / result.2.2 = baseX := by
  rw [hostLadderState, msbBits_zero]
  exact false_prefix_keeps_base a baseX baseNonzero width
    (baseX, 1) one_ne_zero (by simp)

/-- After any number of leading zero bits, the sole one-bit transition
    returns the base x-coordinate and the x-coordinate of its double. -/
theorem hostLadderState_one [DecidableEq K]
    (a baseX y : K) (width : Nat)
    (base : (curve a).Nonsingular baseX y)
    (baseNonzero : baseX ≠ 0) (twoNonzero : (2 : K) ≠ 0) :
    let result := hostLadderState a baseX 1 (width + 1)
    projectiveX result.1 = some baseX ∧
      projectiveX result.2 = groupX a
        ((WeierstrassCurve.Affine.Point.some baseX y base) +
          (WeierstrassCurve.Affine.Point.some baseX y base)) := by
  rw [hostLadderState, msbBits_one]
  simp only [List.foldl_append, List.foldl_cons, List.foldl_nil]
  let prior := (List.replicate width false).foldl
    (fun state bit => ladderStepHost a baseX bit state)
    ((1, 0), (baseX, 1))
  have valid : prior.1 = (1, 0) ∧ prior.2.2 ≠ 0 ∧
      prior.2.1 / prior.2.2 = baseX := by
    exact false_prefix_keeps_base a baseX baseNonzero width
      (baseX, 1) one_ne_zero (by simp)
  have prior_eq : prior = ((1, 0), prior.2) := Prod.ext valid.1 rfl
  change projectiveX (ladderStepHost a baseX true prior).1 = some baseX ∧
    projectiveX (ladderStepHost a baseX true prior).2 =
      groupX a ((WeierstrassCurve.Affine.Point.some baseX y base) +
        (WeierstrassCurve.Affine.Point.some baseX y base))
  rw [prior_eq]
  have step := ladderStepHost_infinity_left a baseX
    prior.2.1 prior.2.2 y true base valid.2.1 valid.2.2
    baseNonzero twoNonzero
  simpa [abstractStep, groupX] using step

theorem hostLadderState_zero_first (a baseX : K) (width : Nat) :
    (hostLadderState a baseX 0 width).1 = (1, 0) := by
  rw [hostLadderState, msbBits_zero]
  apply all_false_steps_keep_infinity
  intro bit member
  exact List.eq_of_mem_replicate member

theorem hostLadderX_zero [Fintype K] [DecidableEq K]
    (cardLarge : 2 < Fintype.card K) (a baseX : K) (width : Nat) :
    hostLadderX a baseX 0 width = 0 := by
  rw [hostLadderX, hostProjectiveX_correct cardLarge,
    hostLadderState_zero_first]
  simp [projectiveX]

theorem hostLadderX_one [Fintype K] [DecidableEq K]
    (cardLarge : 2 < Fintype.card K)
    (a baseX y : K) (width : Nat)
    (base : (curve a).Nonsingular baseX y)
    (baseNonzero : baseX ≠ 0) (twoNonzero : (2 : K) ≠ 0) :
    hostLadderX a baseX 1 (width + 1) = baseX := by
  rw [hostLadderX, hostProjectiveX_correct cardLarge]
  have first := (hostLadderState_one a baseX y width base
    baseNonzero twoNonzero).1
  rw [first]
  rfl

end Cryptopals.MontgomeryLadder
