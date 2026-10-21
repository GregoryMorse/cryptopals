import Mathlib.Tactic

/-! The Jacobian equality test used by both Schoof torsion-ring counters. -/
namespace Cryptopals.SchoofProjective

structure Point (K : Type*) where
  x : K
  y : K
  z : K

@[ext]
theorem Point.ext {K : Type*} {left right : Point K}
    (x : left.x = right.x) (y : left.y = right.y)
    (z : left.z = right.z) : left = right := by
  cases left
  cases right
  cases x
  cases y
  cases z
  rfl

section Ring

variable {K : Type*} [CommRing K] [DecidableEq K]

def samePoint (left right : Point K) : Prop :=
  if left.z = 0 ∨ right.z = 0 then left.z = 0 ∧ right.z = 0
  else
    left.x * right.z ^ 2 = right.x * left.z ^ 2 ∧
    left.y * right.z ^ 3 = right.y * left.z ^ 3

instance decidableSamePoint (left right : Point K) :
    Decidable (samePoint left right) := by
  unfold samePoint
  infer_instance

def mapPoint {S : Type*} [CommRing S] (hom : K →+* S)
    (point : Point K) : Point S :=
  ⟨hom point.x, hom point.y, hom point.z⟩

/-- The nonexceptional Jacobian doubling formula in both torsion-ring hosts. -/
def double (a : K) (point : Point K) : Point K :=
  let xx := point.x * point.x
  let yy := point.y * point.y
  let yyyy := yy * yy
  let s := 4 * point.x * yy
  let z2 := point.z * point.z
  let m := 3 * xx + a * (z2 * z2)
  let x3 := m * m - 2 * s
  ⟨x3, m * (s - x3) - 8 * yyyy, 2 * point.y * point.z⟩

def infinity : Point K := ⟨0, 1, 0⟩

/-- The host branch for infinity and vertical tangents. -/
def doubleHost (a : K) (point : Point K) : Point K :=
  if point.z = 0 ∨ point.y = 0 then infinity else double a point

def crossX (left right : Point K) : K :=
  right.x * left.z ^ 2 - left.x * right.z ^ 2

def crossY (left right : Point K) : K :=
  right.y * left.z ^ 3 - left.y * right.z ^ 3

/-- The nonexceptional distinct-point addition formula in both hosts. -/
def addDistinct (left right : Point K) : Point K :=
  let h := crossX left right
  let r := crossY left right
  let u1h2 := left.x * right.z ^ 2 * h ^ 2
  let x3 := r ^ 2 - h ^ 3 - 2 * u1h2
  ⟨x3, r * (u1h2 - x3) - left.y * right.z ^ 3 * h ^ 3,
    h * left.z * right.z⟩

/-- The exact branch order of the Python and C# Jacobian adders. -/
def addHost (a : K) (left right : Point K) : Point K :=
  if left.z = 0 then right
  else if right.z = 0 then left
  else if crossX left right = 0 then
    if crossY left right = 0 then doubleHost a left else infinity
  else addDistinct left right

theorem samePoint_map_finite {S : Type*} [Field S] [DecidableEq S]
    (hom : K →+* S) (left right : Point K)
    (equal : samePoint left right)
    (leftFinite : hom left.z ≠ 0) (rightFinite : hom right.z ≠ 0) :
    samePoint (mapPoint hom left) (mapPoint hom right) := by
  have leftNonzero : left.z ≠ 0 := by
    intro zero
    exact leftFinite (by simp [zero])
  have rightNonzero : right.z ≠ 0 := by
    intro zero
    exact rightFinite (by simp [zero])
  have cross : left.x * right.z ^ 2 = right.x * left.z ^ 2 ∧
      left.y * right.z ^ 3 = right.y * left.z ^ 3 := by
    simpa [samePoint, leftNonzero, rightNonzero] using equal
  simp only [samePoint, mapPoint, leftFinite, rightFinite,
    or_self, ite_false]
  exact ⟨by simpa only [map_mul, map_pow] using congrArg hom cross.1,
    by simpa only [map_mul, map_pow] using congrArg hom cross.2⟩

end Ring

section Field

variable {K : Type*} [Field K] [DecidableEq K]

def affine (point : Point K) : Option (K × K) :=
  if point.z = 0 then none
  else some (point.x / point.z ^ 2, point.y / point.z ^ 3)

theorem doubleHost_affine_infinity (a : K) (point : Point K)
    (zero : point.z = 0 ∨ point.y = 0) :
    affine (doubleHost a point) = none := by
  simp [doubleHost, zero, affine, infinity]

omit [DecidableEq K] in
theorem double_affine_x (a : K) (point : Point K)
    (zNonzero : point.z ≠ 0) (yNonzero : point.y ≠ 0)
    (twoNonzero : (2 : K) ≠ 0) :
    (double a point).x / (double a point).z ^ 2 =
      ((3 * (point.x / point.z ^ 2) ^ 2 + a) /
        (2 * (point.y / point.z ^ 3))) ^ 2 -
        2 * (point.x / point.z ^ 2) := by
  simp only [double]
  field_simp
  ring

omit [DecidableEq K] in
theorem double_affine_y (a : K) (point : Point K)
    (zNonzero : point.z ≠ 0) (yNonzero : point.y ≠ 0)
    (twoNonzero : (2 : K) ≠ 0) :
    (double a point).y / (double a point).z ^ 3 =
      ((3 * (point.x / point.z ^ 2) ^ 2 + a) /
        (2 * (point.y / point.z ^ 3))) *
        ((point.x / point.z ^ 2) -
          (double a point).x / (double a point).z ^ 2) -
        (point.y / point.z ^ 3) := by
  simp only [double]
  field_simp
  ring

theorem doubleHost_affine_finite (a : K) (point : Point K)
    (zNonzero : point.z ≠ 0) (yNonzero : point.y ≠ 0)
    (twoNonzero : (2 : K) ≠ 0) :
    affine (doubleHost a point) =
      let u := point.x / point.z ^ 2
      let v := point.y / point.z ^ 3
      let slope := (3 * u ^ 2 + a) / (2 * v)
      let x3 := slope ^ 2 - 2 * u
      some (x3, slope * (u - x3) - v) := by
  have finite : (double a point).z ≠ 0 := by
    simp only [double]
    exact mul_ne_zero (mul_ne_zero twoNonzero yNonzero) zNonzero
  simp only [doubleHost, zNonzero, yNonzero, or_self, ite_false,
    affine, finite]
  rw [double_affine_y a point zNonzero yNonzero twoNonzero,
    double_affine_x a point zNonzero yNonzero twoNonzero]

omit [DecidableEq K] in
theorem addDistinct_finite (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (distinct : crossX left right ≠ 0) :
    (addDistinct left right).z ≠ 0 := by
  simp only [addDistinct]
  exact mul_ne_zero (mul_ne_zero distinct leftFinite) rightFinite

omit [DecidableEq K] in
theorem addDistinct_affine_x (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (distinct : crossX left right ≠ 0) :
    (addDistinct left right).x / (addDistinct left right).z ^ 2 =
      let u := left.x / left.z ^ 2
      let v := right.x / right.z ^ 2
      let slope := (right.y / right.z ^ 3 - left.y / left.z ^ 3) / (v - u)
      slope ^ 2 - u - v := by
  have differenceNonzero :
      right.x / right.z ^ 2 - left.x / left.z ^ 2 ≠ 0 := by
    intro zero
    have equal : right.x / right.z ^ 2 = left.x / left.z ^ 2 :=
      sub_eq_zero.mp zero
    have cross := (div_eq_div_iff (pow_ne_zero 2 rightFinite)
      (pow_ne_zero 2 leftFinite)).mp equal
    apply distinct
    simp [crossX, cross]
  have hSquareNonzero :
      (right.x * left.z ^ 2 - left.x * right.z ^ 2) ^ 2 ≠ 0 :=
    pow_ne_zero 2 (by simpa only [crossX] using distinct)
  have expandedNonzero :
      -(left.z ^ 2 * right.z ^ 2 * right.x * left.x * 2) +
        left.z ^ 4 * right.x ^ 2 + right.z ^ 4 * left.x ^ 2 ≠ 0 := by
    convert hSquareNonzero using 1; ring
  simp only [addDistinct, crossX, crossY]
  field_simp [expandedNonzero]
  ring_nf
  field_simp [expandedNonzero]
  have cancel := mul_inv_cancel₀ expandedNonzero
  linear_combination
    (-(left.z ^ 2 * right.x + right.z ^ 2 * left.x)) * cancel

omit [DecidableEq K] in
theorem addDistinct_affine_y_cross (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (distinct : crossX left right ≠ 0) :
    (addDistinct left right).y / (addDistinct left right).z ^ 3 =
      (crossY left right / (crossX left right * left.z * right.z)) *
        (left.x / left.z ^ 2 -
          (addDistinct left right).x / (addDistinct left right).z ^ 2) -
      left.y / left.z ^ 3 := by
  simp only [addDistinct]
  field_simp [leftFinite, rightFinite, distinct]

omit [DecidableEq K] in
theorem chord_slope_cross (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (distinct : crossX left right ≠ 0) :
    crossY left right / (crossX left right * left.z * right.z) =
      (right.y / right.z ^ 3 - left.y / left.z ^ 3) /
        (right.x / right.z ^ 2 - left.x / left.z ^ 2) := by
  have differenceNonzero :
      right.x / right.z ^ 2 - left.x / left.z ^ 2 ≠ 0 := by
    intro zero
    have equal : right.x / right.z ^ 2 = left.x / left.z ^ 2 :=
      sub_eq_zero.mp zero
    have cross := (div_eq_div_iff (pow_ne_zero 2 rightFinite)
      (pow_ne_zero 2 leftFinite)).mp equal
    apply distinct
    simp [crossX, cross]
  simp only [crossX, crossY]
  field_simp [leftFinite, rightFinite, distinct, differenceNonzero]

omit [DecidableEq K] in
theorem addDistinct_affine_y (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (distinct : crossX left right ≠ 0) :
    (addDistinct left right).y / (addDistinct left right).z ^ 3 =
      let u := left.x / left.z ^ 2
      let v := right.x / right.z ^ 2
      let slope := (right.y / right.z ^ 3 - left.y / left.z ^ 3) / (v - u)
      slope * (u - (addDistinct left right).x / (addDistinct left right).z ^ 2) -
        left.y / left.z ^ 3 := by
  rw [addDistinct_affine_y_cross left right leftFinite rightFinite distinct,
    chord_slope_cross left right leftFinite rightFinite distinct]

theorem addDistinct_affine (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (distinct : crossX left right ≠ 0) :
    affine (addDistinct left right) =
      let u := left.x / left.z ^ 2
      let v := right.x / right.z ^ 2
      let slope := (right.y / right.z ^ 3 - left.y / left.z ^ 3) / (v - u)
      let x3 := slope ^ 2 - u - v
      some (x3, slope * (u - x3) - left.y / left.z ^ 3) := by
  have finite := addDistinct_finite left right leftFinite rightFinite distinct
  simp only [affine, finite, ite_false]
  rw [addDistinct_affine_y left right leftFinite rightFinite distinct,
    addDistinct_affine_x left right leftFinite rightFinite distinct]

theorem addHost_left_infinity (a : K) (left right : Point K)
    (leftZero : left.z = 0) : addHost a left right = right := by
  simp [addHost, leftZero]

theorem addHost_right_infinity (a : K) (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightZero : right.z = 0) :
    addHost a left right = left := by
  simp [addHost, leftFinite, rightZero]

theorem addHost_equal (a : K) (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (sameX : crossX left right = 0)
    (sameY : crossY left right = 0) :
    addHost a left right = doubleHost a left := by
  simp [addHost, leftFinite, rightFinite, sameX, sameY]

omit [DecidableEq K] in
theorem crossX_zero_iff_affine_x_eq (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0) :
    crossX left right = 0 ↔
      left.x / left.z ^ 2 = right.x / right.z ^ 2 := by
  rw [div_eq_div_iff (pow_ne_zero 2 leftFinite)
    (pow_ne_zero 2 rightFinite)]
  simp only [crossX, sub_eq_zero]
  exact eq_comm

omit [DecidableEq K] in
theorem crossY_zero_iff_affine_y_eq (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0) :
    crossY left right = 0 ↔
      left.y / left.z ^ 3 = right.y / right.z ^ 3 := by
  rw [div_eq_div_iff (pow_ne_zero 3 leftFinite)
    (pow_ne_zero 3 rightFinite)]
  simp only [crossY, sub_eq_zero]
  exact eq_comm

theorem addHost_opposite (a : K) (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (sameX : crossX left right = 0)
    (differentY : crossY left right ≠ 0) :
    affine (addHost a left right) = none := by
  simp [addHost, leftFinite, rightFinite, sameX, differentY,
    affine, infinity]

theorem addHost_affine_distinct (a : K) (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (distinct : crossX left right ≠ 0) :
    affine (addHost a left right) =
      let u := left.x / left.z ^ 2
      let v := right.x / right.z ^ 2
      let slope := (right.y / right.z ^ 3 - left.y / left.z ^ 3) / (v - u)
      let x3 := slope ^ 2 - u - v
      some (x3, slope * (u - x3) - left.y / left.z ^ 3) := by
  rw [show addHost a left right = addDistinct left right by
    simp [addHost, leftFinite, rightFinite, distinct]]
  exact addDistinct_affine left right leftFinite rightFinite distinct

theorem samePoint_finite_iff_affine (left right : Point K)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0) :
    samePoint left right ↔
      left.x / left.z ^ 2 = right.x / right.z ^ 2 ∧
      left.y / left.z ^ 3 = right.y / right.z ^ 3 := by
  have leftSquare := pow_ne_zero 2 leftFinite
  have rightSquare := pow_ne_zero 2 rightFinite
  have leftCube := pow_ne_zero 3 leftFinite
  have rightCube := pow_ne_zero 3 rightFinite
  simp only [samePoint, leftFinite, rightFinite, or_self, ite_false]
  constructor
  · intro ⟨xCross, yCross⟩
    exact ⟨(div_eq_div_iff leftSquare rightSquare).2 xCross,
      (div_eq_div_iff leftCube rightCube).2 yCross⟩
  · intro ⟨xAffine, yAffine⟩
    exact ⟨(div_eq_div_iff leftSquare rightSquare).1 xAffine,
      (div_eq_div_iff leftCube rightCube).1 yAffine⟩

theorem samePoint_iff_affine (left right : Point K) :
    samePoint left right ↔ affine left = affine right := by
  by_cases leftZero : left.z = 0
  · by_cases rightZero : right.z = 0
    · simp [samePoint, affine, leftZero, rightZero]
    · simp [samePoint, affine, leftZero, rightZero]
  · by_cases rightZero : right.z = 0
    · simp [samePoint, affine, leftZero, rightZero]
    · rw [samePoint_finite_iff_affine left right leftZero rightZero]
      simp [affine, leftZero, rightZero, Prod.mk.injEq]

end Field

end Cryptopals.SchoofProjective
