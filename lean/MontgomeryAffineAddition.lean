import MontgomeryShortGroup

set_option autoImplicit false
set_option Elab.async false

/-! Complete affine addition in the reduced Montgomery coordinates
\(v^2 = d(u^3 + 3cu^2 + u)\). The option `none` represents infinity. -/
namespace Cryptopals.MontgomeryAffineAddition

open WeierstrassCurve
open MontgomeryShortGroup (scaledMontgomery toShort)
open AffineGroupTranslation (coordinates)

variable {K : Type*} [Field K]

def reduced (c d : K) (point : (scaledMontgomery c d).Point) : Option (K × K) :=
  (coordinates point).map (fun pair => (pair.1 / d, pair.2 / d))

private def lineSum (c d u v otherU slope : K) : K × K :=
  let resultU := slope ^ 2 / d - 3 * c - u - otherU
  (resultU, slope * (u - resultU) - v)

def addCoordinates [DecidableEq K] (c d : K) : Option (K × K) → Option (K × K) → Option (K × K)
  | none, right => right
  | left, none => left
  | some (u, v), some (otherU, otherV) =>
    if u = otherU ∧ v = -otherV then none
    else
      let slope := if u = otherU then d * (3 * u ^ 2 + 6 * c * u + 1) / (2 * v)
        else (v - otherV) / (u - otherU)
      some (lineSum c d u v otherU slope)

private theorem negY_eq (c d x y : K) : (scaledMontgomery c d).negY x y = -y := by
  simp [Affine.negY, scaledMontgomery]

theorem tangent_denominator_ne_zero (c d u v otherV : K) (scale : d ≠ 0)
    (left : (scaledMontgomery c d).Nonsingular (d * u) (d * v))
    (right : (scaledMontgomery c d).Nonsingular (d * u) (d * otherV))
    (nonvertical : v ≠ -otherV) : 2 * v ≠ 0 := by
  have possibilities := Affine.Y_eq_of_X_eq left.1 right.1 (rfl : d * u = d * u)
  rw [negY_eq, ← mul_neg] at possibilities
  have ordinate : v = otherV := by
    rcases possibilities with same | inverse
    · exact mul_left_cancel₀ scale same
    · exact (nonvertical (mul_left_cancel₀ scale inverse)).elim
  intro vertical
  apply nonvertical
  rw [← ordinate, eq_neg_iff_add_eq_zero, ← two_mul]
  exact vertical

private theorem reduced_line_sum (c d u v otherU slope : K) (scale : d ≠ 0) :
    let W := scaledMontgomery c d
    (W.addX (d * u) (d * otherU) slope / d,
      W.addY (d * u) (d * otherU) (d * v) slope / d) = lineSum c d u v otherU slope := by
  intro W
  let resultU := (lineSum c d u v otherU slope).1
  have x : W.addX (d * u) (d * otherU) slope = resultU * d := by
    simp only [W, Affine.addX, scaledMontgomery, zero_mul, add_zero, resultU, lineSum]
    field_simp [scale]
  apply Prod.ext
  · exact (div_eq_iff scale).2 x
  · rw [Affine.addY, negY_eq, Affine.negAddY, x]
    apply (div_eq_iff scale).2
    change -(slope * (resultU * d - d * u) + d * v) = (slope * (u - resultU) - v) * d
    ring

theorem finite_add_correct [DecidableEq K] (c d u v otherU otherV : K) (scale : d ≠ 0)
    (left : (scaledMontgomery c d).Nonsingular (d * u) (d * v))
    (right : (scaledMontgomery c d).Nonsingular (d * otherU) (d * otherV)) :
    addCoordinates c d (some (u, v)) (some (otherU, otherV)) =
      reduced c d (Affine.Point.some (d * u) (d * v) left +
        Affine.Point.some (d * otherU) (d * otherV) right) := by
  let W := scaledMontgomery c d
  by_cases vertical : u = otherU ∧ v = -otherV
  · have sameX : d * u = d * otherU := congrArg (d * ·) vertical.1
    have oppositeY : d * v = W.negY (d * otherU) (d * otherV) := by
      rw [negY_eq, ← mul_neg, vertical.2]
    rw [addCoordinates, ite_eq_left vertical, Affine.Point.add_of_Y_eq sameX oppositeY]
    rfl
  · have finite : ¬(d * u = d * otherU ∧ d * v = W.negY (d * otherU) (d * otherV)) := by
      rintro ⟨sameX, oppositeY⟩
      rw [negY_eq, ← mul_neg] at oppositeY
      exact vertical ⟨mul_left_cancel₀ scale sameX, mul_left_cancel₀ scale oppositeY⟩
    let slope := if u = otherU then d * (3 * u ^ 2 + 6 * c * u + 1) / (2 * v)
      else (v - otherV) / (u - otherU)
    have slopeEq : W.slope (d * u) (d * otherU) (d * v) (d * otherV) = slope := by
      by_cases sameX : u = otherU
      · have rawX : d * u = d * otherU := congrArg (d * ·) sameX
        have rawY : d * v ≠ W.negY (d * otherU) (d * otherV) := fun same => finite ⟨rawX, same⟩
        rw [Affine.slope_of_Y_ne rawX rawY]
        simp only [W, scaledMontgomery, Affine.negY, zero_mul, sub_zero, slope, ite_eq_left sameX]
        rw [show 3 * (d * u) ^ 2 + 2 * (3 * c * d) * (d * u) + d ^ 2 =
              d * (d * (3 * u ^ 2 + 6 * c * u + 1)) by ring,
            show d * v - -(d * v) = d * (2 * v) by ring,
            mul_div_mul_left _ _ scale]
      · have rawX : d * u ≠ d * otherU := fun same => sameX (mul_left_cancel₀ scale same)
        rw [Affine.slope_of_X_ne rawX]
        simp only [slope, ite_eq_right sameX, ← mul_sub, mul_div_mul_left _ _ scale]
    rw [addCoordinates, ite_eq_right vertical, Affine.Point.add_some finite]
    change some (lineSum c d u v otherU slope) =
      some (W.addX (d * u) (d * otherU) _ / d, W.addY (d * u) (d * otherU) (d * v) _ / d)
    rw [slopeEq]
    exact congrArg some (reduced_line_sum c d u v otherU slope scale).symm

theorem add_correct [DecidableEq K] (c d : K) (scale : d ≠ 0)
    (left right : (scaledMontgomery c d).Point) :
    addCoordinates c d (reduced c d left) (reduced c d right) = reduced c d (left + right) := by
  cases left with
  | zero => simp [reduced, coordinates, addCoordinates, ← Affine.Point.zero_def]
  | some x y validLeft =>
    cases right with
    | zero => simp [reduced, coordinates, addCoordinates, ← Affine.Point.zero_def]
    | some otherX otherY validRight =>
      have normalize (value : K) : d * (value / d) = value := by
        rw [mul_comm, div_mul_cancel₀ _ scale]
      have leftFits : (scaledMontgomery c d).Nonsingular (d * (x / d)) (d * (y / d)) := by
        simpa only [normalize] using validLeft
      have rightFits : (scaledMontgomery c d).Nonsingular
          (d * (otherX / d)) (d * (otherY / d)) := by
        simpa only [normalize] using validRight
      simpa only [normalize, reduced, coordinates, Option.map_some] using
        finite_add_correct c d (x / d) (y / d) (otherX / d) (otherY / d) scale leftFits rightFits

theorem translated_reduced [DecidableEq K] (c d : K) (scale : d ≠ 0)
    (point : (scaledMontgomery c d).Point) :
    coordinates (toShort c d point) =
      (reduced c d point).map (fun pair => (d * (pair.1 + c), d * pair.2)) := by
  rw [MontgomeryShortGroup.translated_coordinates]
  cases point with
  | zero => rfl
  | some x y valid =>
    simp only [reduced, coordinates, Option.map_some, Option.some.injEq, Prod.mk.injEq]
    constructor
    · field_simp [scale]
    · rw [mul_comm, div_mul_cancel₀ _ scale]

theorem translated_sum [DecidableEq K] (c d : K) (scale : d ≠ 0)
    (left right : (scaledMontgomery c d).Point) :
    coordinates (toShort c d left + toShort c d right) =
      (addCoordinates c d (reduced c d left) (reduced c d right)).map
        (fun pair => (d * (pair.1 + c), d * pair.2)) := by
  rw [← map_add (toShort c d), add_correct c d scale]
  exact translated_reduced c d scale (left + right)

end Cryptopals.MontgomeryAffineAddition
