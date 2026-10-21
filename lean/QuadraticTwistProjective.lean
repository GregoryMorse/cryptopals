import QuadraticTwistLadder

/-! Lift the twist group-law identities from affine `u:1` inputs to the
    arbitrary nondegenerate projective pairs carried by the host loop. -/
namespace Cryptopals.QuadraticTwistProjective

open Cryptopals.MontgomeryLadder
open Cryptopals.QuadraticTwistLadder
open Cryptopals.QuadraticTwistCount

variable {K : Type*} [Field K]

theorem projectiveX_scale [DecidableEq K] (scale x z : K) (nonzero : scale ≠ 0) :
    projectiveX (scale * x, scale * z) = projectiveX (x, z) := by
  by_cases z_zero : z = 0
  · simp [projectiveX, z_zero]
  · have scaled_nonzero := mul_ne_zero nonzero z_zero
    simp [projectiveX, z_zero, scaled_nonzero,
      mul_div_mul_left _ _ nonzero]

def groupU (c d : K)
    (point : (shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).Point) :
    Option K :=
  (shortGroupX (shortA c * d ^ 2) (shortB c * d ^ 3) point).map
    (fun x => x / d - c)

theorem groupU_neg (c d : K)
    (point : (shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).Point) :
    groupU c d (-point) = groupU c d point := by
  cases point with
  | zero => rfl
  | some x y proof =>
    simp [groupU, shortGroupX,
      WeierstrassCurve.Affine.Point.neg_some]

/-- A finite projective input representing a twist point doubles to the
    decoded Mathlib group x-coordinate, including the vertical case. -/
theorem twist_double_projectiveX_eq_groupX [DecidableEq K]
    (c d X Z u v : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (finite : Z ≠ 0) (represents : X / Z = u)
    (on_twist : v ^ 2 = d * rhs (3 * c) u)
    (point : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v)) :
    projectiveX (doubleXZ (3 * c) (X, Z)) =
      (shortGroupX (shortA c * d ^ 2) (shortB c * d ^ 3)
        (WeierstrassCurve.Affine.Point.some _ _ point +
          WeierstrassCurve.Affine.Point.some _ _ point)).map
            (fun x => x / d - c) := by
  have scaled_x : Z * u = X := by
    rw [← represents]
    field_simp [finite]
  have scaled := doubleXZ_scales (3 * c) Z u 1
  simp only [scaled_x, mul_one] at scaled
  rw [scaled]
  rw [projectiveX_scale (Z ^ 4) _ _ (pow_ne_zero 4 finite)]
  exact (scaled_twist_double_groupX_all c d u v d_nonzero
    two_nonzero on_twist point).symm

/-- Differential addition on arbitrary finite projective representatives
    agrees with addition in the actual scaled twist group. -/
theorem twist_add_projectiveX_eq_groupX
    [DecidableEq K] (c d X₁ Z₁ X₂ Z₂ u₁ v₁ u₂ v₂ : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0)
    (left_finite : Z₁ ≠ 0) (right_finite : Z₂ ≠ 0)
    (left_represents : X₁ / Z₁ = u₁)
    (right_represents : X₂ / Z₂ = u₂)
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
    projectiveX (differentialAddXZ differenceU (X₁, Z₁) (X₂, Z₂)) =
      (shortGroupX (shortA c * d ^ 2) (shortB c * d ^ 3)
        (WeierstrassCurve.Affine.Point.some _ _ left +
          WeierstrassCurve.Affine.Point.some _ _ right)).map
            (fun x => x / d - c) := by
  dsimp only
  have scaled_x₁ : Z₁ * u₁ = X₁ := by
    rw [← left_represents]
    field_simp [left_finite]
  have scaled_x₂ : Z₂ * u₂ = X₂ := by
    rw [← right_represents]
    field_simp [right_finite]
  have scaled := differentialAddXZ_scales
    (twistAntiChordNumerator (3 * c) d u₁ v₁ u₂ v₂ /
      (d * (u₂ - u₁) ^ 2))
    Z₁ Z₂ u₁ 1 u₂ 1
  simp only [scaled_x₁, scaled_x₂, mul_one] at scaled
  rw [scaled]
  rw [projectiveX_scale ((Z₁ * Z₂) ^ 2) _ _
    (pow_ne_zero 2 (mul_ne_zero left_finite right_finite))]
  exact twist_differentialAddXZ_projectiveX_eq_groupX
    c d u₁ v₁ u₂ v₂ d_nonzero left_on right_on distinct
    anti_nonzero left right

/-- The fixed differential parameter can be supplied directly by the
    *actual* twist-group difference, as it is in the ladder invariant. -/
theorem twist_add_projectiveX_eq_groupU_of_difference
    [DecidableEq K] (c d baseU X₁ Z₁ X₂ Z₂ u₁ v₁ u₂ v₂ : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0) (base_nonzero : baseU ≠ 0)
    (left_finite : Z₁ ≠ 0) (right_finite : Z₂ ≠ 0)
    (left_represents : X₁ / Z₁ = u₁)
    (right_represents : X₂ / Z₂ = u₂)
    (left_on : v₁ ^ 2 = d * rhs (3 * c) u₁)
    (right_on : v₂ ^ 2 = d * rhs (3 * c) u₂)
    (distinct : u₁ ≠ u₂)
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₁ + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₂ + c)) (d * v₂))
    (difference : groupU c d
      (WeierstrassCurve.Affine.Point.some _ _ left -
        WeierstrassCurve.Affine.Point.some _ _ right) = some baseU) :
    projectiveX (differentialAddXZ baseU (X₁, Z₁) (X₂, Z₂)) =
      groupU c d
        (WeierstrassCurve.Affine.Point.some _ _ left +
          WeierstrassCurve.Affine.Point.some _ _ right) := by
  have ratio : baseU =
      twistAntiChordNumerator (3 * c) d u₁ v₁ u₂ v₂ /
        (d * (u₂ - u₁) ^ 2) := by
    unfold groupU at difference
    rw [scaled_twist_groupX_sub_distinct c d u₁ v₁ u₂ v₂
      d_nonzero distinct left right] at difference
    exact (Option.some.inj difference).symm
  have anti_nonzero :
      twistAntiChordNumerator (3 * c) d u₁ v₁ u₂ v₂ ≠ 0 := by
    intro zero
    apply base_nonzero
    rw [ratio, zero, zero_div]
  rw [ratio]
  exact twist_add_projectiveX_eq_groupX c d X₁ Z₁ X₂ Z₂
    u₁ v₁ u₂ v₂ d_nonzero left_finite right_finite
    left_represents right_represents left_on right_on distinct
    anti_nonzero left right

/-- Both branches of the exact host swap/update/swap step refine the
    actual quadratic-twist group schedule for distinct finite inputs. -/
theorem twist_ladderStepHost_regular
    [DecidableEq K] (c d baseU X₁ Z₁ X₂ Z₂ u₁ v₁ u₂ v₂ : K)
    (bit : Bool)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (base_nonzero : baseU ≠ 0)
    (left_finite : Z₁ ≠ 0) (right_finite : Z₂ ≠ 0)
    (left_represents : X₁ / Z₁ = u₁)
    (right_represents : X₂ / Z₂ = u₂)
    (left_on : v₁ ^ 2 = d * rhs (3 * c) u₁)
    (right_on : v₂ ^ 2 = d * rhs (3 * c) u₂)
    (distinct : u₁ ≠ u₂)
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₁ + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₂ + c)) (d * v₂))
    (difference : groupU c d
      (WeierstrassCurve.Affine.Point.some _ _ left -
        WeierstrassCurve.Affine.Point.some _ _ right) = some baseU) :
    let P : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Point := .some _ _ left
    let Q : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Point := .some _ _ right
    let coordinates := ladderStepHost (3 * c) baseU bit
      ((X₁, Z₁), (X₂, Z₂))
    let points := abstractStep bit (P, Q)
    projectiveX coordinates.1 = groupU c d points.1 ∧
      projectiveX coordinates.2 = groupU c d points.2 := by
  have swapped_difference : groupU c d
      (WeierstrassCurve.Affine.Point.some _ _ right -
        WeierstrassCurve.Affine.Point.some _ _ left) = some baseU := by
    calc
      groupU c d
          (WeierstrassCurve.Affine.Point.some _ _ right -
            WeierstrassCurve.Affine.Point.some _ _ left) =
        groupU c d (-(WeierstrassCurve.Affine.Point.some _ _ left -
          WeierstrassCurve.Affine.Point.some _ _ right)) := by rw [neg_sub]
      _ = groupU c d (WeierstrassCurve.Affine.Point.some _ _ left -
          WeierstrassCurve.Affine.Point.some _ _ right) := groupU_neg _ _ _
      _ = some baseU := difference
  cases bit with
  | false =>
      simp only [ladderStepHost_branches, abstractStep]
      constructor
      · exact twist_double_projectiveX_eq_groupX c d X₁ Z₁ u₁ v₁
          d_nonzero two_nonzero left_finite left_represents left_on left
      · exact twist_add_projectiveX_eq_groupU_of_difference
          c d baseU X₁ Z₁ X₂ Z₂ u₁ v₁ u₂ v₂
          d_nonzero base_nonzero left_finite right_finite
          left_represents right_represents left_on right_on
          distinct left right difference
  | true =>
      simp only [ladderStepHost_branches, abstractStep, ite_true]
      constructor
      · have addition := twist_add_projectiveX_eq_groupU_of_difference
          c d baseU X₂ Z₂ X₁ Z₁ u₂ v₂ u₁ v₁
          d_nonzero base_nonzero right_finite left_finite
          right_represents left_represents right_on left_on
          distinct.symm right left swapped_difference
        simpa only [add_comm (WeierstrassCurve.Affine.Point.some _ _ right)
          (WeierstrassCurve.Affine.Point.some _ _ left)] using addition
      · exact twist_double_projectiveX_eq_groupX c d X₂ Z₂ u₂ v₂
          d_nonzero two_nonzero right_finite right_represents right_on right

/-- Equal finite projective u-coordinates with opposite twist points add to
    infinity on both sides, for any nonzero input scaling. -/
theorem twist_add_projectiveX_opposite_eq_groupU
    [DecidableEq K] (c d baseU X₁ Z₁ X₂ Z₂ u v₁ v₂ : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (left_finite : Z₁ ≠ 0) (right_finite : Z₂ ≠ 0)
    (left_represents : X₁ / Z₁ = u)
    (right_represents : X₂ / Z₂ = u)
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v₂))
    (opposite : v₁ = -v₂) :
    projectiveX (differentialAddXZ baseU (X₁, Z₁) (X₂, Z₂)) =
      groupU c d
        (WeierstrassCurve.Affine.Point.some _ _ left +
          WeierstrassCurve.Affine.Point.some _ _ right) := by
  classical
  have same_ratio : X₁ / Z₁ = X₂ / Z₂ :=
    left_represents.trans right_represents.symm
  have cross : X₁ * Z₂ = X₂ * Z₁ :=
    (div_eq_div_iff left_finite right_finite).mp same_ratio
  have denominator_zero :
      (differentialAddXZ baseU (X₁, Z₁) (X₂, Z₂)).2 = 0 := by
    simp [differentialAddXZ,
      show X₁ * Z₂ - Z₁ * X₂ = 0 by linear_combination cross]
  have neg_y : d * v₁ =
      (shortCurve (shortA c * d ^ 2)
        (shortB c * d ^ 3)).negY (d * (u + c)) (d * v₂) := by
    simp [shortCurve, WeierstrassCurve.Affine.negY, opposite]
  rw [WeierstrassCurve.Affine.Point.add_of_Y_eq rfl neg_y]
  simp [projectiveX, groupU, shortGroupX, denominator_zero]

/-- The equal-u opposite-point branch of the exact host step refines the
    abstract twist-group schedule for either scalar bit. -/
theorem twist_ladderStepHost_opposite
    [DecidableEq K] (c d baseU X₁ Z₁ X₂ Z₂ u v₁ v₂ : K) (bit : Bool)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (left_finite : Z₁ ≠ 0) (right_finite : Z₂ ≠ 0)
    (left_represents : X₁ / Z₁ = u)
    (right_represents : X₂ / Z₂ = u)
    (left_on : v₁ ^ 2 = d * rhs (3 * c) u)
    (right_on : v₂ ^ 2 = d * rhs (3 * c) u)
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v₂))
    (opposite : v₁ = -v₂) :
    let P : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Point := .some _ _ left
    let Q : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Point := .some _ _ right
    let coordinates := ladderStepHost (3 * c) baseU bit
      ((X₁, Z₁), (X₂, Z₂))
    let points := abstractStep bit (P, Q)
    projectiveX coordinates.1 = groupU c d points.1 ∧
      projectiveX coordinates.2 = groupU c d points.2 := by
  classical
  have swapped_opposite : v₂ = -v₁ := by
    rw [opposite]
    simp
  cases bit with
  | false =>
      simp only [ladderStepHost_branches, abstractStep]
      constructor
      · exact twist_double_projectiveX_eq_groupX c d X₁ Z₁ u v₁
          d_nonzero two_nonzero left_finite left_represents left_on left
      · exact twist_add_projectiveX_opposite_eq_groupU
          c d baseU X₁ Z₁ X₂ Z₂ u v₁ v₂
          left_finite right_finite left_represents right_represents
          left right opposite
  | true =>
      simp only [ladderStepHost_branches, abstractStep, ite_true]
      constructor
      · have addition := twist_add_projectiveX_opposite_eq_groupU
          c d baseU X₂ Z₂ X₁ Z₁ u v₂ v₁
          right_finite left_finite right_represents left_represents
          right left swapped_opposite
        simpa only [add_comm (WeierstrassCurve.Affine.Point.some _ _ right)
          (WeierstrassCurve.Affine.Point.some _ _ left)] using addition
      · exact twist_double_projectiveX_eq_groupX c d X₂ Z₂ u v₂
          d_nonzero two_nonzero right_finite right_represents right_on right

/-- A valid projective infinity on the left and a scaled finite base point
    refine either branch of the quadratic-twist group step. -/
theorem twist_ladderStepHost_infinity_left
    [DecidableEq K] (c d baseU infinityX X Z v : K) (bit : Bool)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (base_nonzero : baseU ≠ 0) (infinity_valid : infinityX ≠ 0)
    (finite : Z ≠ 0) (represents : X / Z = baseU)
    (on_twist : v ^ 2 = d * rhs (3 * c) baseU)
    (point : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (baseU + c)) (d * v)) :
    let P : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Point := .some _ _ point
    let coordinates := ladderStepHost (3 * c) baseU bit
      ((infinityX, 0), (X, Z))
    let points := abstractStep bit (0, P)
    projectiveX coordinates.1 = groupU c d points.1 ∧
      projectiveX coordinates.2 = groupU c d points.2 := by
  have base_decodes : groupU c d
      (WeierstrassCurve.Affine.Point.some _ _ point) = some baseU := by
    simp only [groupU, shortGroupX, Option.map_some, Option.some.injEq]
    field_simp [d_nonzero]
    ring
  cases bit with
  | false =>
      simp only [ladderStepHost_branches, abstractStep,
        Bool.false_eq_true, ite_false, zero_add]
      constructor
      · simpa [groupU, shortGroupX] using
          projectiveX_doubleXZ_infinity (3 * c) infinityX
      · rw [differentialAddXZ_infinite_left baseU infinityX X Z
          base_nonzero infinity_valid finite represents]
        exact base_decodes.symm
  | true =>
      simp only [ladderStepHost_branches, abstractStep, ite_true, zero_add]
      constructor
      · rw [differentialAddXZ_infinite_right baseU X Z infinityX
          base_nonzero finite infinity_valid represents]
        simpa only [add_zero] using base_decodes.symm
      · exact twist_double_projectiveX_eq_groupX c d X Z baseU v
          d_nonzero two_nonzero finite represents on_twist point

/-- The dual state with a scaled infinity on the right also refines both
    branches of the quadratic-twist group step. -/
theorem twist_ladderStepHost_infinity_right
    [DecidableEq K] (c d baseU X Z infinityX v : K) (bit : Bool)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (base_nonzero : baseU ≠ 0) (finite : Z ≠ 0)
    (represents : X / Z = baseU) (infinity_valid : infinityX ≠ 0)
    (on_twist : v ^ 2 = d * rhs (3 * c) baseU)
    (point : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (baseU + c)) (d * v)) :
    let P : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Point := .some _ _ point
    let coordinates := ladderStepHost (3 * c) baseU bit
      ((X, Z), (infinityX, 0))
    let points := abstractStep bit (P, 0)
    projectiveX coordinates.1 = groupU c d points.1 ∧
      projectiveX coordinates.2 = groupU c d points.2 := by
  have base_decodes : groupU c d
      (WeierstrassCurve.Affine.Point.some _ _ point) = some baseU := by
    simp only [groupU, shortGroupX, Option.map_some, Option.some.injEq]
    field_simp [d_nonzero]
    ring
  cases bit with
  | false =>
      simp only [ladderStepHost_branches, abstractStep,
        Bool.false_eq_true, ite_false, add_zero]
      constructor
      · exact twist_double_projectiveX_eq_groupX c d X Z baseU v
          d_nonzero two_nonzero finite represents on_twist point
      · rw [differentialAddXZ_infinite_right baseU X Z infinityX
          base_nonzero finite infinity_valid represents]
        exact base_decodes.symm
  | true =>
      simp only [ladderStepHost_branches, abstractStep, ite_true, add_zero]
      constructor
      · rw [differentialAddXZ_infinite_left baseU infinityX X Z
          base_nonzero infinity_valid finite represents]
        simpa only [zero_add] using base_decodes.symm
      · simpa [groupU, shortGroupX] using
          projectiveX_doubleXZ_infinity (3 * c) infinityX

/-- A nonzero fixed difference coordinate excludes the two unit-root
    midpoint coordinates; otherwise the doubled point decodes to zero or
    infinity, contradicting that fixed difference. -/
theorem opposite_unit_root_excluded [DecidableEq K]
    (c d baseU u v₁ v₂ : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (base_nonzero : baseU ≠ 0)
    (on_twist : v₁ ^ 2 = d * rhs (3 * c) u)
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v₂))
    (opposite : v₁ = -v₂)
    (difference : groupU c d
      (WeierstrassCurve.Affine.Point.some _ _ left -
        WeierstrassCurve.Affine.Point.some _ _ right) = some baseU) :
    u ^ 2 ≠ 1 := by
  let P : (shortCurve (shortA c * d ^ 2)
    (shortB c * d ^ 3)).Point := .some _ _ left
  let Q : (shortCurve (shortA c * d ^ 2)
    (shortB c * d ^ 3)).Point := .some _ _ right
  have neg_y : d * v₁ =
      (shortCurve (shortA c * d ^ 2)
        (shortB c * d ^ 3)).negY (d * (u + c)) (d * v₂) := by
    simp [shortCurve, WeierstrassCurve.Affine.negY, opposite]
  have points_opposite : P = -Q := by
    dsimp [P, Q]
    simp only [WeierstrassCurve.Affine.Point.some.injEq]
    exact ⟨trivial, neg_y⟩
  have difference_double : P - Q = P + P := by
    rw [sub_eq_add_neg, ← points_opposite]
  have doubled : projectiveX (doubleXZ (3 * c) (u, 1)) =
      some baseU := by
    have step := twist_double_projectiveX_eq_groupX c d u 1 u v₁
      d_nonzero two_nonzero one_ne_zero (by simp) on_twist left
    rw [difference_double] at difference
    simpa only [groupU] using step.trans difference
  intro unit_root
  have numerator_zero : (doubleXZ (3 * c) (u, 1)).1 = 0 := by
    simp [doubleXZ, show u * u = 1 by simpa [pow_two] using unit_root]
  rw [projectiveX] at doubled
  by_cases denominator_zero : (doubleXZ (3 * c) (u, 1)).2 = 0
  · simp [denominator_zero] at doubled
  · simp [denominator_zero, numerator_zero] at doubled
    exact base_nonzero doubled.symm

/-- Opposite finite ladder inputs whose group difference is the nonzero
    fixed base point produce a valid projective infinity, at any scaling. -/
theorem opposite_projective_infinity_valid_of_difference [DecidableEq K]
    (c d baseU X₁ Z₁ X₂ Z₂ u v₁ v₂ : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (base_nonzero : baseU ≠ 0)
    (left_finite : Z₁ ≠ 0) (right_finite : Z₂ ≠ 0)
    (left_represents : X₁ / Z₁ = u)
    (right_represents : X₂ / Z₂ = u)
    (on_twist : v₁ ^ 2 = d * rhs (3 * c) u)
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v₂))
    (opposite : v₁ = -v₂)
    (difference : groupU c d
      (WeierstrassCurve.Affine.Point.some _ _ left -
        WeierstrassCurve.Affine.Point.some _ _ right) = some baseU) :
    (differentialAddXZ baseU (X₁, Z₁) (X₂, Z₂)).2 = 0 ∧
      (differentialAddXZ baseU (X₁, Z₁) (X₂, Z₂)).1 ≠ 0 := by
  exact differentialAddXZ_same_x_valid_infinity baseU
    X₁ Z₁ X₂ Z₂ u left_finite right_finite
    left_represents right_represents
    (opposite_unit_root_excluded c d baseU u v₁ v₂
      d_nonzero two_nonzero base_nonzero on_twist
      left right opposite difference)

theorem decoded_scaled_u (c d u : K) (d_nonzero : d ≠ 0) :
    d * (u + c) / d - c = u := by
  field_simp [d_nonzero]
  ring

theorem groupU_scaled_point (c d u v : K)
    (d_nonzero : d ≠ 0)
    (proof : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v)) :
    groupU c d (WeierstrassCurve.Affine.Point.some _ _ proof) =
      some u := by
  simp only [groupU, shortGroupX, Option.map_some, Option.some.injEq]
  field_simp [d_nonzero]
  ring

/-- Every finite point on the scaled short curve lifts back to the
    Montgomery twist equation used by the x-only host. -/
theorem twist_on_of_short_point [Fintype K] [DecidableEq K]
    (c d x y : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0)
    (point : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular x y) :
    (y / d) ^ 2 = d * rhs (3 * c) (x / d - c) := by
  have equation : y ^ 2 =
      x ^ 3 + (shortA c * d ^ 2) * x + shortB c * d ^ 3 :=
    (shortCurve_equation_iff _ _ _ _).mp
      ((shortCurve (shortA c * d ^ 2)
        (shortB c * d ^ 3)).equation_iff_nonsingular.mpr point)
  rw [← shifted_rhs c (x / d - c)]
  field_simp [d_nonzero]
  linear_combination equation

/-- Every nonidentity short-twist group point has the host's u-coordinate
    and a lift satisfying the exact nonsquare-scaled Montgomery equation. -/
theorem finite_twist_point_as_montgomery
    [Fintype K] [DecidableEq K] (c d : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0)
    (P : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Point) (finite : P ≠ 0) :
    ∃ (u v : K) (proof : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v)),
      P = .some _ _ proof ∧ v ^ 2 = d * rhs (3 * c) u := by
  cases P with
  | zero => exact (finite rfl).elim
  | some x y point =>
      let u : K := x / d - c
      let v : K := y / d
      have x_eq : d * (u + c) = x := by
        dsimp [u]
        field_simp [d_nonzero]
        ring
      have y_eq : d * v = y := by
        dsimp [v]
        field_simp [d_nonzero]
      have lifted : (shortCurve (shortA c * d ^ 2)
          (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v) := by
        rw [x_eq, y_eq]
        exact point
      refine ⟨u, v, lifted, ?_, ?_⟩
      · simp only [WeierstrassCurve.Affine.Point.some.injEq]
        exact ⟨x_eq.symm, y_eq.symm⟩
      · exact twist_on_of_short_point c d x y d_nonzero point

/-- A group identity must have a nonzero-X projective infinity; a finite
    point must have a nonzero denominator and the exact decoded u-coordinate. -/
def RepresentsTwistPoint (c d : K)
    (point : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Point) (coords : K × K) : Prop :=
  match point with
  | .zero => coords.2 = 0 ∧ coords.1 ≠ 0
  | .some x _ _ => coords.2 ≠ 0 ∧ coords.1 / coords.2 = x / d - c

theorem representsTwistPoint_iff [DecidableEq K] (c d : K)
    (point : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Point) (coords : K × K) :
    RepresentsTwistPoint c d point coords ↔
      projectiveX coords = groupU c d point ∧
        (coords.1 ≠ 0 ∨ coords.2 ≠ 0) := by
  cases point with
  | zero =>
      simp only [RepresentsTwistPoint, groupU, shortGroupX,
        Option.map_none, projectiveX]
      by_cases denominator : coords.2 = 0
      · simp [denominator]
      · simp [denominator]
  | some x y proof =>
      simp only [RepresentsTwistPoint, groupU, shortGroupX,
        Option.map_some]
      by_cases denominator : coords.2 = 0
      · simp [projectiveX, denominator]
      · simp [projectiveX, denominator]

theorem finite_same_u_implies_opposite
    [DecidableEq K] (c d baseU u v₁ v₂ : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0)
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u + c)) (d * v₂))
    (difference : groupU c d
      (WeierstrassCurve.Affine.Point.some _ _ left -
        WeierstrassCurve.Affine.Point.some _ _ right) = some baseU) :
    v₁ = -v₂ := by
  have same_x :
      (WeierstrassCurve.Affine.Point.some _ _ left).xRep =
        (WeierstrassCurve.Affine.Point.some _ _ right).xRep := by
    simp [WeierstrassCurve.Affine.Point.xRep_some]
  rcases WeierstrassCurve.Affine.Point.eq_or_eq_neg_of_xRep_eq_xRep
    same_x with equal | opposite
  · have zero_difference :
        (WeierstrassCurve.Affine.Point.some _ _ left :
          (shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).Point) -
          WeierstrassCurve.Affine.Point.some _ _ right = 0 := by
      rw [equal]
      exact sub_self _
    rw [zero_difference] at difference
    simp [groupU, shortGroupX] at difference
  · rw [WeierstrassCurve.Affine.Point.neg_some] at opposite
    have y_equal : d * v₁ = -(d * v₂) := by
      have coordinates : d * (u + c) = d * (u + c) ∧
          d * v₁ = (shortCurve (shortA c * d ^ 2)
            (shortB c * d ^ 3)).negY (d * (u + c)) (d * v₂) := by
        simpa only [WeierstrassCurve.Affine.Point.some.injEq] using opposite
      simpa [shortCurve, WeierstrassCurve.Affine.negY] using coordinates.2
    apply mul_left_cancel₀ d_nonzero
    simpa only [mul_neg] using y_equal

/-- A nonzero fixed group difference rules out equal finite twist points.
    The remaining equal-u case is necessarily the opposite-point midpoint. -/
theorem twist_ladderStepHost_finite
    [DecidableEq K] (c d baseU X₁ Z₁ X₂ Z₂ u₁ v₁ u₂ v₂ : K)
    (bit : Bool)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (base_nonzero : baseU ≠ 0)
    (left_finite : Z₁ ≠ 0) (right_finite : Z₂ ≠ 0)
    (left_represents : X₁ / Z₁ = u₁)
    (right_represents : X₂ / Z₂ = u₂)
    (left_on : v₁ ^ 2 = d * rhs (3 * c) u₁)
    (right_on : v₂ ^ 2 = d * rhs (3 * c) u₂)
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₁ + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₂ + c)) (d * v₂))
    (difference : groupU c d
      (WeierstrassCurve.Affine.Point.some _ _ left -
        WeierstrassCurve.Affine.Point.some _ _ right) = some baseU) :
    let P : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Point := .some _ _ left
    let Q : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Point := .some _ _ right
    let coordinates := ladderStepHost (3 * c) baseU bit
      ((X₁, Z₁), (X₂, Z₂))
    let points := abstractStep bit (P, Q)
    projectiveX coordinates.1 = groupU c d points.1 ∧
      projectiveX coordinates.2 = groupU c d points.2 := by
  by_cases distinct : u₁ ≠ u₂
  · exact twist_ladderStepHost_regular c d baseU X₁ Z₁ X₂ Z₂
      u₁ v₁ u₂ v₂ bit d_nonzero two_nonzero base_nonzero
      left_finite right_finite left_represents right_represents
      left_on right_on distinct left right difference
  · have same : u₁ = u₂ := of_not_not distinct
    cases same
    have opposite := finite_same_u_implies_opposite c d baseU
      u₁ v₁ v₂ d_nonzero left right difference
    exact twist_ladderStepHost_opposite c d baseU X₁ Z₁ X₂ Z₂
      u₁ v₁ v₂ bit d_nonzero two_nonzero left_finite right_finite
      left_represents right_represents left_on right_on
      left right opposite

/-- A nonsingular Montgomery parameter cannot make both homogeneous
    doubling coordinates zero at a finite affine input. -/
theorem doubleXZ_affine_nondegenerate (a u : K)
    (two_nonzero : (2 : K) ≠ 0) (nonsingular : a ^ 2 ≠ 4) :
    (doubleXZ a (u, 1)).1 ≠ 0 ∨
      (doubleXZ a (u, 1)).2 ≠ 0 := by
  rw [doubleXZ_affine]
  by_cases numerator : (u ^ 2 - 1) ^ 2 = 0
  · have unit : u ^ 2 - 1 = 0 := by
      have square : (u ^ 2 - 1) * (u ^ 2 - 1) = 0 := by
        simpa [pow_two] using numerator
      exact (mul_eq_zero.mp square).elim id id
    have u_nonzero : u ≠ 0 := by
      intro zero
      rw [zero] at unit
      norm_num at unit
    have four_nonzero : (4 : K) ≠ 0 := by
      have four : (4 : K) = 2 ^ 2 := by ring
      rw [four]
      exact pow_ne_zero 2 two_nonzero
    right
    intro denominator
    have factor : u ^ 2 + a * u + 1 = 0 := by
      exact (mul_eq_zero.mp denominator).resolve_left
        (mul_ne_zero four_nonzero u_nonzero)
    have relation : a + 2 * u = 0 := by
      linear_combination u * factor - (u + a) * unit
    apply nonsingular
    linear_combination (a - 2 * u) * relation + 4 * unit
  · exact Or.inl numerator

theorem doubleXZ_finite_nondegenerate (a X Z : K)
    (two_nonzero : (2 : K) ≠ 0) (nonsingular : a ^ 2 ≠ 4)
    (finite : Z ≠ 0) :
    (doubleXZ a (X, Z)).1 ≠ 0 ∨
      (doubleXZ a (X, Z)).2 ≠ 0 := by
  have scaled_x : Z * (X / Z) = X := by
    field_simp [finite]
  have scaled := doubleXZ_scales a Z (X / Z) 1
  simp only [scaled_x, mul_one] at scaled
  rw [scaled]
  rcases doubleXZ_affine_nondegenerate a (X / Z) two_nonzero
    nonsingular with numerator | denominator
  · exact Or.inl (mul_ne_zero (pow_ne_zero 4 finite) numerator)
  · exact Or.inr (mul_ne_zero (pow_ne_zero 4 finite) denominator)

/-- Differential addition of adjacent finite twist points preserves a valid
    projective pair, including the equal-u opposite-point midpoint. -/
theorem twist_finite_differential_nondegenerate
    [DecidableEq K] (c d baseU X₁ Z₁ X₂ Z₂ u₁ v₁ u₂ v₂ : K)
    [(shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).IsElliptic]
    (d_nonzero : d ≠ 0) (two_nonzero : (2 : K) ≠ 0)
    (base_nonzero : baseU ≠ 0)
    (left_finite : Z₁ ≠ 0) (right_finite : Z₂ ≠ 0)
    (left_represents : X₁ / Z₁ = u₁)
    (right_represents : X₂ / Z₂ = u₂)
    (left_on : v₁ ^ 2 = d * rhs (3 * c) u₁)
    (left : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₁ + c)) (d * v₁))
    (right : (shortCurve (shortA c * d ^ 2)
      (shortB c * d ^ 3)).Nonsingular (d * (u₂ + c)) (d * v₂))
    (difference : groupU c d
      (WeierstrassCurve.Affine.Point.some _ _ left -
        WeierstrassCurve.Affine.Point.some _ _ right) = some baseU) :
    (differentialAddXZ baseU (X₁, Z₁) (X₂, Z₂)).1 ≠ 0 ∨
      (differentialAddXZ baseU (X₁, Z₁) (X₂, Z₂)).2 ≠ 0 := by
  by_cases distinct : u₁ ≠ u₂
  · exact Or.inr (differentialAddXZ_distinct_valid_finite
      baseU X₁ Z₁ X₂ Z₂ u₁ u₂ base_nonzero
      left_finite right_finite left_represents right_represents distinct)
  · have same : u₁ = u₂ := of_not_not distinct
    cases same
    have opposite := finite_same_u_implies_opposite c d baseU
      u₁ v₁ v₂ d_nonzero left right difference
    exact Or.inl (opposite_projective_infinity_valid_of_difference
      c d baseU X₁ Z₁ X₂ Z₂ u₁ v₁ v₂
      d_nonzero two_nonzero base_nonzero
      left_finite right_finite left_represents right_represents
      left_on left right opposite difference).2

end Cryptopals.QuadraticTwistProjective
