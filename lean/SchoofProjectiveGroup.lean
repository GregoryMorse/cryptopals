import SchoofProjective
import SchoofTraceCRT
import SchoofTorsionRing
import SchoofComponentSplit
import QuadraticTwistCount

/-! Bridge the host's Jacobian branch to Mathlib's short-Weierstrass group. -/
namespace Cryptopals.SchoofProjectiveGroup

open Cryptopals.SchoofProjective
open Cryptopals.QuadraticTwistCount

variable {K : Type*} [Field K] [DecidableEq K]

def groupAffine (a b : K) (point : (shortCurve a b).Point) : Option (K × K) :=
  match point with
  | .zero => none
  | .some x y _ => some (x, y)

omit [DecidableEq K] in
theorem groupAffine_injective (a b : K) :
    Function.Injective (groupAffine a b) := by
  intro left right equal
  cases left with
  | zero =>
      cases right with
      | zero => rfl
      | some x y proof => simp [groupAffine] at equal
  | some lx ly leftProof =>
      cases right with
      | zero => simp [groupAffine] at equal
      | some rx ry rightProof =>
          simp only [groupAffine, Option.some.injEq, Prod.mk.injEq] at equal
          rcases equal with ⟨xEqual, yEqual⟩
          subst rx
          subst ry
          rfl

theorem affine_eq_group_onCurve (a b : K) (raw : Point K)
    (group : (shortCurve a b).Point)
    (agreement : affine raw = groupAffine a b group)
    (finite : raw.z ≠ 0) :
    (shortCurve a b).Nonsingular
      (raw.x / raw.z ^ 2) (raw.y / raw.z ^ 3) := by
  cases group with
  | zero =>
      have impossible : False := by
        simp [affine, groupAffine, finite] at agreement
      exact False.elim impossible
  | some x y proof =>
      have coords : (raw.x / raw.z ^ 2, raw.y / raw.z ^ 3) = (x, y) := by
        simpa [affine, groupAffine, finite] using agreement
      rcases Prod.mk.inj coords with ⟨xEqual, yEqual⟩
      rw [xEqual, yEqual]
      exact proof

theorem group_add_distinct (a b u₁ v₁ u₂ v₂ : K)
    [(shortCurve a b).IsElliptic]
    (left : (shortCurve a b).Nonsingular u₁ v₁)
    (right : (shortCurve a b).Nonsingular u₂ v₂)
    (differentX : u₁ ≠ u₂) :
    groupAffine a b
      (WeierstrassCurve.Affine.Point.some u₁ v₁ left +
        WeierstrassCurve.Affine.Point.some u₂ v₂ right) =
      let slope := (v₂ - v₁) / (u₂ - u₁)
      let x₃ := slope ^ 2 - u₁ - u₂
      some (x₃, slope * (u₁ - x₃) - v₁) := by
  have slopeEq : (v₁ - v₂) / (u₁ - u₂) =
      (v₂ - v₁) / (u₂ - u₁) := by
    rw [← neg_sub v₂ v₁, ← neg_sub u₂ u₁, neg_div_neg_eq]
  rw [WeierstrassCurve.Affine.Point.add_of_X_ne differentX]
  simp [groupAffine, shortCurve, WeierstrassCurve.Affine.slope, differentX,
    WeierstrassCurve.Affine.addX, WeierstrassCurve.Affine.addY,
    WeierstrassCurve.Affine.negY, WeierstrassCurve.Affine.negAddY, slopeEq]
  ring_nf

theorem host_add_distinct_eq_group (a b : K) [(shortCurve a b).IsElliptic]
    (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (different : crossX left right ≠ 0)
    (leftOnCurve : (shortCurve a b).Nonsingular
      (left.x / left.z ^ 2) (left.y / left.z ^ 3))
    (rightOnCurve : (shortCurve a b).Nonsingular
      (right.x / right.z ^ 2) (right.y / right.z ^ 3)) :
    affine (addHost a left right) =
      groupAffine a b
        (WeierstrassCurve.Affine.Point.some _ _ leftOnCurve +
          WeierstrassCurve.Affine.Point.some _ _ rightOnCurve) := by
  have differentAffine : left.x / left.z ^ 2 ≠ right.x / right.z ^ 2 := by
    intro equal
    have cross := (div_eq_div_iff (pow_ne_zero 2 leftFinite)
      (pow_ne_zero 2 rightFinite)).mp equal
    apply different
    simp [crossX, cross]
  rw [addHost_affine_distinct a left right leftFinite rightFinite different,
    group_add_distinct a b _ _ _ _ leftOnCurve rightOnCurve differentAffine]

theorem group_add_opposite (a b u₁ v₁ u₂ v₂ : K)
    [(shortCurve a b).IsElliptic]
    (left : (shortCurve a b).Nonsingular u₁ v₁)
    (right : (shortCurve a b).Nonsingular u₂ v₂)
    (sameX : u₁ = u₂) (differentY : v₁ ≠ v₂) :
    groupAffine a b
      (WeierstrassCurve.Affine.Point.some u₁ v₁ left +
        WeierstrassCurve.Affine.Point.some u₂ v₂ right) = none := by
  have leftEquation : v₁ ^ 2 = u₁ ^ 3 + a * u₁ + b := by
    have h := left.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have rightEquation : v₂ ^ 2 = u₂ ^ 3 + a * u₂ + b := by
    have h := right.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have squares : v₁ ^ 2 = v₂ ^ 2 := by
    rw [sameX] at leftEquation
    exact leftEquation.trans rightEquation.symm
  have productZero : (v₁ - v₂) * (v₁ + v₂) = 0 := by
    calc
      (v₁ - v₂) * (v₁ + v₂) = v₁ ^ 2 - v₂ ^ 2 := by ring
      _ = 0 := sub_eq_zero.mpr squares
  have opposite : v₁ = -v₂ := by
    rcases mul_eq_zero.mp productZero with equal | opposite
    · exact False.elim (differentY (sub_eq_zero.mp equal))
    · exact add_eq_zero_iff_eq_neg.mp opposite
  have negY : v₁ = (shortCurve a b).negY u₂ v₂ := by
    simpa [shortCurve, WeierstrassCurve.Affine.negY] using opposite
  rw [WeierstrassCurve.Affine.Point.add_of_Y_eq sameX negY]
  rfl

theorem host_add_opposite_eq_group (a b : K) [(shortCurve a b).IsElliptic]
    (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (sameX : crossX left right = 0)
    (differentY : crossY left right ≠ 0)
    (leftOnCurve : (shortCurve a b).Nonsingular
      (left.x / left.z ^ 2) (left.y / left.z ^ 3))
    (rightOnCurve : (shortCurve a b).Nonsingular
      (right.x / right.z ^ 2) (right.y / right.z ^ 3)) :
    affine (addHost a left right) =
      groupAffine a b
        (WeierstrassCurve.Affine.Point.some _ _ leftOnCurve +
          WeierstrassCurve.Affine.Point.some _ _ rightOnCurve) := by
  have sameAffineX :=
    (crossX_zero_iff_affine_x_eq left right leftFinite rightFinite).mp sameX
  have differentAffineY : left.y / left.z ^ 3 ≠ right.y / right.z ^ 3 := by
    intro equal
    exact differentY
      ((crossY_zero_iff_affine_y_eq left right leftFinite rightFinite).mpr equal)
  rw [addHost_opposite a left right leftFinite rightFinite sameX differentY,
    group_add_opposite a b _ _ _ _ leftOnCurve rightOnCurve
      sameAffineX differentAffineY]

theorem group_double_nonvertical (a b u v : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Nonsingular u v)
    (twoNonzero : (2 : K) ≠ 0) (vNonzero : v ≠ 0) :
    groupAffine a b
      (WeierstrassCurve.Affine.Point.some u v point +
        WeierstrassCurve.Affine.Point.some u v point) =
      let slope := (3 * u ^ 2 + a) / (2 * v)
      let x₃ := slope ^ 2 - 2 * u
      some (x₃, slope * (u - x₃) - v) := by
  have notVertical : v ≠ (shortCurve a b).negY u v := by
    intro vertical
    have opposite : v = -v := by
      simpa [shortCurve, WeierstrassCurve.Affine.negY] using vertical
    have zero : (2 : K) * v = 0 := by
      calc
        (2 : K) * v = v - -v := by ring
        _ = 0 := sub_eq_zero.mpr opposite
    exact (mul_ne_zero twoNonzero vNonzero) zero
  have nonopposite : v ≠ -v := by
    simpa [shortCurve, WeierstrassCurve.Affine.negY] using notVertical
  rw [WeierstrassCurve.Affine.Point.add_self_of_Y_ne notVertical]
  simp [groupAffine, shortCurve, WeierstrassCurve.Affine.slope,
    WeierstrassCurve.Affine.addX, WeierstrassCurve.Affine.addY,
    WeierstrassCurve.Affine.negY, WeierstrassCurve.Affine.negAddY,
    nonopposite]
  ring_nf
  simp

theorem group_double_vertical (a b u : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Nonsingular u 0) :
    groupAffine a b
      (WeierstrassCurve.Affine.Point.some u 0 point +
        WeierstrassCurve.Affine.Point.some u 0 point) = none := by
  have vertical : (0 : K) = (shortCurve a b).negY u 0 := by
    simp [shortCurve, WeierstrassCurve.Affine.negY]
  rw [WeierstrassCurve.Affine.Point.add_self_of_Y_eq vertical]
  rfl

/-- The classical cubic 3-division relation forces a nonvertical point to
    have order dividing three. -/
theorem three_torsion_of_psi3_equation (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3 : 3 * x ^ 4 + 6 * a * x ^ 2 + 12 * b * x - a ^ 2 = 0) :
    3 • (WeierstrassCurve.Affine.Point.some x y point) = 0 := by
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y point
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := point.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have numerator : (3 * x ^ 2 + a) ^ 2 = 12 * x * y ^ 2 := by
    have difference : (3 * x ^ 2 + a) ^ 2 - 12 * x * y ^ 2 = 0 := by
      calc
        (3 * x ^ 2 + a) ^ 2 - 12 * x * y ^ 2 =
            -(3 * x ^ 4 + 6 * a * x ^ 2 + 12 * b * x - a ^ 2) := by
          rw [curve]
          ring
        _ = 0 := by rw [psi3]; ring
    exact sub_eq_zero.mp difference
  have denominator : (2 : K) * y ≠ 0 := mul_ne_zero twoNonzero yNonzero
  have xDouble : ((3 * x ^ 2 + a) / (2 * y)) ^ 2 - 2 * x = x := by
    have squareEq : ((3 * x ^ 2 + a) / (2 * y)) ^ 2 = 3 * x := by
      field_simp [denominator]
      linear_combination numerator
    rw [squareEq]
    ring
  have negAffine : groupAffine a b (-P) = some (x, -y) := by
    change groupAffine a b
      (-WeierstrassCurve.Affine.Point.some x y point) = some (x, -y)
    rw [WeierstrassCurve.Affine.Point.neg_some]
    simp [groupAffine, shortCurve, WeierstrassCurve.Affine.negY]
  have doubleEqualsNeg : P + P = -P := by
    apply groupAffine_injective a b
    rw [group_double_nonvertical a b x y point twoNonzero yNonzero]
    rw [negAffine]
    simp [xDouble]
  change 3 • P = 0
  rw [show (3 : Nat) = 2 + 1 by decide, add_nsmul]
  simp only [two_nsmul, one_nsmul]
  rw [doubleEqualsNeg, neg_add_cancel]

/-- A root of the exact host `psi_3` base polynomial gives a three-torsion
    point once its curve and nonvertical premises are certified. -/
theorem three_torsion_of_hostPsi3_root (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (root : (SchoofTorsionRing.hostPsi3 a b).eval x = 0) :
    3 • (WeierstrassCurve.Affine.Point.some x y point) = 0 := by
  apply three_torsion_of_psi3_equation a b x y point
    twoNonzero yNonzero
  simpa only [SchoofTorsionRing.hostPsi3_eval] using root

/-- Conversely, the explicit double-and-add law forces the host `psi_3`
    polynomial to vanish at every nonvertical three-torsion point. -/
theorem hostPsi3_root_of_three_torsion (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (torsion : 3 • (WeierstrassCurve.Affine.Point.some x y point) = 0) :
    (SchoofTorsionRing.hostPsi3 a b).eval x = 0 := by
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y point
  have triple : (P + P) + P = 0 := by
    change 3 • P = 0 at torsion
    rw [show (3 : Nat) = 2 + 1 by decide, add_nsmul] at torsion
    simpa only [two_nsmul, one_nsmul] using torsion
  have doubleEqualsNeg : P + P = -P :=
    add_eq_zero_iff_eq_neg.mp triple
  have negAffine : groupAffine a b (-P) = some (x, -y) := by
    change groupAffine a b
      (-WeierstrassCurve.Affine.Point.some x y point) = some (x, -y)
    rw [WeierstrassCurve.Affine.Point.neg_some]
    simp [groupAffine, shortCurve, WeierstrassCurve.Affine.negY]
  have doubled := congrArg (groupAffine a b) doubleEqualsNeg
  rw [group_double_nonvertical a b x y point twoNonzero yNonzero,
    negAffine] at doubled
  have xDouble : ((3 * x ^ 2 + a) / (2 * y)) ^ 2 - 2 * x = x := by
    exact congrArg Prod.fst (Option.some.inj doubled)
  have denominator : (2 : K) * y ≠ 0 := mul_ne_zero twoNonzero yNonzero
  have numerator : (3 * x ^ 2 + a) ^ 2 = 12 * x * y ^ 2 := by
    field_simp [denominator] at xDouble
    linear_combination xDouble
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := point.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  rw [SchoofTorsionRing.hostPsi3_eval]
  calc
    3 * x ^ 4 + 6 * a * x ^ 2 + 12 * b * x - a ^ 2 =
        -((3 * x ^ 2 + a) ^ 2 - 12 * x * y ^ 2) := by
      rw [curve]
      ring
    _ = 0 := by rw [numerator]; ring

theorem hostPsi3_root_iff_three_torsion (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0) :
    (SchoofTorsionRing.hostPsi3 a b).eval x = 0 ↔
      3 • (WeierstrassCurve.Affine.Point.some x y point) = 0 := by
  constructor
  · exact three_torsion_of_hostPsi3_root a b x y point
      twoNonzero yNonzero
  · exact hostPsi3_root_of_three_torsion a b x y point
      twoNonzero yNonzero

/-- A finite point killed by three cannot be a vertical two-torsion point. -/
theorem three_torsion_nonvertical (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Nonsingular x y)
    (torsion : 3 • (WeierstrassCurve.Affine.Point.some x y point) = 0) :
    y ≠ 0 := by
  intro vertical
  subst y
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x 0 point
  have doubleZero : P + P = 0 := by
    apply groupAffine_injective a b
    rw [group_double_vertical a b x point]
    rfl
  have triple : (P + P) + P = 0 := by
    change 3 • P = 0 at torsion
    rw [show (3 : Nat) = 2 + 1 by decide, add_nsmul] at torsion
    simpa only [two_nsmul, one_nsmul] using torsion
  rw [doubleZero, zero_add] at triple
  exact (WeierstrassCurve.Affine.Point.some_ne_zero point) triple

/-- On a nonsingular curve, the cubic and `psi_3` have no common root, so a
    `psi_3` point cannot be vertical. This discharges the remaining premise
    of the explicit tripling calculation. -/
theorem hostPsi3_root_exact_order_three (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (root : (SchoofTorsionRing.hostPsi3 a b).eval x = 0) :
    addOrderOf (WeierstrassCurve.Affine.Point.some x y point) = 3 := by
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := point.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have yNonzero : y ≠ 0 := by
    intro yZero
    have cubicRoot : (SchoofTorsionRing.cubic a b).eval x = 0 := by
      rw [SchoofTorsionRing.cubic_evaluate]
      rw [yZero] at curve
      simpa using curve.symm
    exact (SchoofComponentSplit.psi3_nonzero_at_cubic_root
      a b x nonsingular cubicRoot) root
  have torsion := three_torsion_of_hostPsi3_root a b x y
    point twoNonzero yNonzero root
  exact SchoofTraceCRT.prime_torsion_exact_order 3 (by decide)
    _ (by simp) torsion

/-- For every finite point on an elliptic short-Weierstrass curve in odd
    characteristic, the exact host `psi_3` root condition is equivalent to
    three-torsion. The vertical branch is impossible on either side. -/
theorem hostPsi3_root_iff_three_torsion_full (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0) :
    (SchoofTorsionRing.hostPsi3 a b).eval x = 0 ↔
      3 • (WeierstrassCurve.Affine.Point.some x y point) = 0 := by
  constructor
  · intro root
    have order := hostPsi3_root_exact_order_three a b x y point
      twoNonzero nonsingular root
    rw [← order]
    exact addOrderOf_nsmul_eq_zero _
  · intro torsion
    exact hostPsi3_root_of_three_torsion a b x y point
      twoNonzero (three_torsion_nonvertical a b x y point torsion) torsion

theorem host_double_eq_group (a b : K) [(shortCurve a b).IsElliptic]
    (point : Point K) (finite : point.z ≠ 0)
    (twoNonzero : (2 : K) ≠ 0)
    (onCurve : (shortCurve a b).Nonsingular
      (point.x / point.z ^ 2) (point.y / point.z ^ 3)) :
    affine (doubleHost a point) =
      groupAffine a b
        (WeierstrassCurve.Affine.Point.some _ _ onCurve +
          WeierstrassCurve.Affine.Point.some _ _ onCurve) := by
  by_cases yZero : point.y = 0
  · have affineYZero : point.y / point.z ^ 3 = 0 := by simp [yZero]
    have groupZero := group_double_vertical a b
      (point.x / point.z ^ 2) (affineYZero ▸ onCurve)
    rw [doubleHost_affine_infinity a point (Or.inr yZero)]
    simpa [affineYZero] using groupZero.symm
  · have affineYNonzero : point.y / point.z ^ 3 ≠ 0 :=
      div_ne_zero yZero (pow_ne_zero 3 finite)
    rw [doubleHost_affine_finite a point finite yZero twoNonzero,
      group_double_nonvertical a b _ _ onCurve twoNonzero affineYNonzero]

theorem host_add_equal_eq_group (a b : K) [(shortCurve a b).IsElliptic]
    (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (sameX : crossX left right = 0)
    (sameY : crossY left right = 0)
    (twoNonzero : (2 : K) ≠ 0)
    (leftOnCurve : (shortCurve a b).Nonsingular
      (left.x / left.z ^ 2) (left.y / left.z ^ 3))
    (rightOnCurve : (shortCurve a b).Nonsingular
      (right.x / right.z ^ 2) (right.y / right.z ^ 3)) :
    affine (addHost a left right) =
      groupAffine a b
        (WeierstrassCurve.Affine.Point.some _ _ leftOnCurve +
          WeierstrassCurve.Affine.Point.some _ _ rightOnCurve) := by
  have xEqual :=
    (crossX_zero_iff_affine_x_eq left right leftFinite rightFinite).mp sameX
  have yEqual :=
    (crossY_zero_iff_affine_y_eq left right leftFinite rightFinite).mp sameY
  have pointEqual :
      WeierstrassCurve.Affine.Point.some _ _ leftOnCurve =
        WeierstrassCurve.Affine.Point.some _ _ rightOnCurve := by
    simpa only [WeierstrassCurve.Affine.Point.some.injEq] using
      And.intro xEqual yEqual
  rw [addHost_equal a left right leftFinite rightFinite sameX sameY,
    ← pointEqual]
  exact host_double_eq_group a b left leftFinite twoNonzero leftOnCurve

theorem host_add_finite_eq_group (a b : K) [(shortCurve a b).IsElliptic]
    (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (twoNonzero : (2 : K) ≠ 0)
    (leftOnCurve : (shortCurve a b).Nonsingular
      (left.x / left.z ^ 2) (left.y / left.z ^ 3))
    (rightOnCurve : (shortCurve a b).Nonsingular
      (right.x / right.z ^ 2) (right.y / right.z ^ 3)) :
    affine (addHost a left right) =
      groupAffine a b
        (WeierstrassCurve.Affine.Point.some _ _ leftOnCurve +
          WeierstrassCurve.Affine.Point.some _ _ rightOnCurve) := by
  by_cases sameX : crossX left right = 0
  · by_cases sameY : crossY left right = 0
    · exact host_add_equal_eq_group a b left right leftFinite rightFinite
        sameX sameY twoNonzero leftOnCurve rightOnCurve
    · exact host_add_opposite_eq_group a b left right leftFinite rightFinite
        sameX sameY leftOnCurve rightOnCurve
  · exact host_add_distinct_eq_group a b left right leftFinite rightFinite
      sameX leftOnCurve rightOnCurve

/-- Decode a host representative, using a curve certificate only when finite. -/
def decode (a b : K) (point : Point K)
    (onCurve : ∀ _h : point.z ≠ 0,
      (shortCurve a b).Nonsingular
        (point.x / point.z ^ 2) (point.y / point.z ^ 3)) :
    (shortCurve a b).Point :=
  if h : point.z = 0 then 0
  else WeierstrassCurve.Affine.Point.some _ _ (onCurve h)

theorem groupAffine_decode (a b : K) (point : Point K)
    (onCurve : ∀ _h : point.z ≠ 0,
      (shortCurve a b).Nonsingular
        (point.x / point.z ^ 2) (point.y / point.z ^ 3)) :
    groupAffine a b (decode a b point onCurve) = affine point := by
  by_cases zero : point.z = 0
  · simp [decode, groupAffine, affine, zero]
  · simp [decode, groupAffine, affine, zero]

/-- The host's Jacobian equality test has exactly Mathlib point equality as
    its meaning, including the point at infinity. -/
theorem samePoint_iff_decode_eq (a b : K) (left right : Point K)
    (leftOnCurve : ∀ _h : left.z ≠ 0,
      (shortCurve a b).Nonsingular
        (left.x / left.z ^ 2) (left.y / left.z ^ 3))
    (rightOnCurve : ∀ _h : right.z ≠ 0,
      (shortCurve a b).Nonsingular
        (right.x / right.z ^ 2) (right.y / right.z ^ 3)) :
    samePoint left right ↔
      decode a b left leftOnCurve = decode a b right rightOnCurve := by
  rw [samePoint_iff_affine]
  constructor
  · intro equal
    apply groupAffine_injective a b
    simpa only [groupAffine_decode] using equal
  · intro equal
    rw [← groupAffine_decode a b left leftOnCurve,
      ← groupAffine_decode a b right rightOnCurve, equal]

/-- A trace scan using the host's projective equality has the correct unique
    answer once each target and scalar multiple decodes to its group value.
    This isolates the still-open source arithmetic and Frobenius premises. -/
theorem projective_trace_scan_singleton (a b : K)
    [(shortCurve a b).IsElliptic]
    (ell characteristic actual : Nat)
    (point image second : (shortCurve a b).Point)
    (target : Point K) (scaled : Nat → Point K)
    (targetOnCurve : ∀ _h : target.z ≠ 0,
      (shortCurve a b).Nonsingular
        (target.x / target.z ^ 2) (target.y / target.z ^ 3))
    (scaledOnCurve : ∀ candidate, ∀ _h : (scaled candidate).z ≠ 0,
      (shortCurve a b).Nonsingular
        ((scaled candidate).x / (scaled candidate).z ^ 2)
        ((scaled candidate).y / (scaled candidate).z ^ 3))
    (targetMeaning : decode a b target targetOnCurve =
      second + characteristic • point)
    (scaledMeaning : ∀ candidate < ell,
      decode a b (scaled candidate) (scaledOnCurve candidate) =
        candidate • image)
    (order : addOrderOf image = ell)
    (actualBound : actual < ell)
    (actualEquation : second + characteristic • point = actual • image) :
    Cryptopals.SchoofTraceCRT.matchingTraces ell
      (fun candidate => decide (samePoint target (scaled candidate))) =
        [actual] := by
  classical
  apply Cryptopals.SchoofTraceCRT.matching_refined_traces_singleton
    ell characteristic actual point image second _ order actualBound actualEquation
  intro candidate bound
  apply Bool.decide_congr
  rw [samePoint_iff_decode_eq a b target (scaled candidate)
    targetOnCurve (scaledOnCurve candidate), targetMeaning,
    scaledMeaning candidate bound]

theorem host_add_eq_group (a b : K) [(shortCurve a b).IsElliptic]
    (left right : Point K) (twoNonzero : (2 : K) ≠ 0)
    (leftOnCurve : ∀ _h : left.z ≠ 0,
      (shortCurve a b).Nonsingular
        (left.x / left.z ^ 2) (left.y / left.z ^ 3))
    (rightOnCurve : ∀ _h : right.z ≠ 0,
      (shortCurve a b).Nonsingular
        (right.x / right.z ^ 2) (right.y / right.z ^ 3)) :
    affine (addHost a left right) =
      groupAffine a b
        (decode a b left leftOnCurve + decode a b right rightOnCurve) := by
  by_cases leftZero : left.z = 0
  · rw [addHost_left_infinity a left right leftZero]
    rw [show decode a b left leftOnCurve = 0 by simp [decode, leftZero]]
    simp only [zero_add]
    exact (groupAffine_decode a b right rightOnCurve).symm
  · by_cases rightZero : right.z = 0
    · rw [addHost_right_infinity a left right leftZero rightZero]
      rw [show decode a b right rightOnCurve = 0 by simp [decode, rightZero]]
      simp only [add_zero]
      exact (groupAffine_decode a b left leftOnCurve).symm
    · simp only [decode, leftZero, rightZero, dite_false]
      exact host_add_finite_eq_group a b left right leftZero rightZero
        twoNonzero (leftOnCurve leftZero) (rightOnCurve rightZero)

theorem host_add_onCurve (a b : K) [(shortCurve a b).IsElliptic]
    (left right : Point K) (twoNonzero : (2 : K) ≠ 0)
    (leftOnCurve : ∀ _h : left.z ≠ 0,
      (shortCurve a b).Nonsingular
        (left.x / left.z ^ 2) (left.y / left.z ^ 3))
    (rightOnCurve : ∀ _h : right.z ≠ 0,
      (shortCurve a b).Nonsingular
        (right.x / right.z ^ 2) (right.y / right.z ^ 3))
    (finite : (addHost a left right).z ≠ 0) :
    (shortCurve a b).Nonsingular
      ((addHost a left right).x / (addHost a left right).z ^ 2)
      ((addHost a left right).y / (addHost a left right).z ^ 3) := by
  exact affine_eq_group_onCurve a b _ _
    (host_add_eq_group a b left right twoNonzero leftOnCurve rightOnCurve)
    finite

theorem decode_host_add_eq_group (a b : K) [(shortCurve a b).IsElliptic]
    (left right : Point K) (twoNonzero : (2 : K) ≠ 0)
    (leftOnCurve : ∀ _h : left.z ≠ 0,
      (shortCurve a b).Nonsingular
        (left.x / left.z ^ 2) (left.y / left.z ^ 3))
    (rightOnCurve : ∀ _h : right.z ≠ 0,
      (shortCurve a b).Nonsingular
        (right.x / right.z ^ 2) (right.y / right.z ^ 3)) :
    decode a b (addHost a left right)
        (host_add_onCurve a b left right twoNonzero leftOnCurve rightOnCurve) =
      decode a b left leftOnCurve + decode a b right rightOnCurve := by
  apply groupAffine_injective a b
  rw [groupAffine_decode]
  exact host_add_eq_group a b left right twoNonzero leftOnCurve rightOnCurve

end Cryptopals.SchoofProjectiveGroup
