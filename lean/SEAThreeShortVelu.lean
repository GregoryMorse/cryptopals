import SEAThreeTateCurve
import QuadraticTwistCount

import Mathlib.Tactic

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The short-Weierstrass coordinates of the marked level-three Tate
curve and its normalized Vélu target. These algebraic formulas are the
bridge to the general short-curve quotient theorem. -/
namespace Cryptopals.SEAThreeShortVelu

open Cryptopals.QuadraticTwistCount
open Cryptopals.SEAThreeEtaParameter

def sourceA {F : Type*} [Field F] (t : F) : F :=
  -(t * (t ^ 3 - 24)) / 48

def sourceB {F : Type*} [Field F] (t : F) : F :=
  (t ^ 6 - 36 * t ^ 3 + 216) / 864

def markedX {F : Type*} [Field F] (t : F) : F :=
  t ^ 2 / 12

def markedY {F : Type*} [Field F] : F :=
  1 / 2

def targetA {F : Type*} [Field F] (t : F) : F :=
  -(t * (t ^ 3 + 216)) / 48

def targetB {F : Type*} [Field F] (t : F) : F :=
  (t ^ 6 - 540 * t ^ 3 - 5832) / 864

theorem small_denominators {F : Type*} [Field F]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (12 : F) ≠ 0 ∧ (48 : F) ≠ 0 ∧ (864 : F) ≠ 0 := by
  have h12 : (12 : F) = 2 ^ 2 * 3 := by norm_num
  have h48 : (48 : F) = 2 ^ 4 * 3 := by norm_num
  have h864 : (864 : F) = 2 ^ 5 * 3 ^ 3 := by norm_num
  rw [h12, h48, h864]
  exact ⟨mul_ne_zero (pow_ne_zero _ two) three,
    mul_ne_zero (pow_ne_zero _ two) three,
    mul_ne_zero (pow_ne_zero _ two) (pow_ne_zero _ three)⟩

theorem marked_point_equation {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (shortCurve (sourceA t) (sourceB t)).Equation
      (markedX t) (markedY (F := F)) := by
  rw [WeierstrassCurve.Affine.equation_iff]
  simp only [shortCurve, zero_mul, add_zero]
  obtain ⟨h12, h48, h864⟩ := small_denominators two three
  unfold sourceA sourceB markedX markedY
  field_simp [two, h12, h48, h864]
  ring

theorem target_a_from_velu_sum {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    sourceA t - 5 * (6 * markedX t ^ 2 + 2 * sourceA t) =
      targetA t := by
  obtain ⟨h12, h48, _⟩ := small_denominators two three
  unfold sourceA markedX targetA
  field_simp [h12, h48]
  ring

theorem target_b_from_velu_sum {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    sourceB t - 7 *
      (10 * markedX t ^ 3 + 6 * sourceA t * markedX t + 4 * sourceB t) =
      targetB t := by
  obtain ⟨h12, h48, h864⟩ := small_denominators two three
  unfold sourceA sourceB markedX targetB
  field_simp [h12, h48, h864]
  ring

theorem short_source_discriminant {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (shortCurve (sourceA t) (sourceB t)).Δ = t ^ 3 - 27 := by
  obtain ⟨_, h48, h864⟩ := small_denominators two three
  simp [shortCurve, WeierstrassCurve.Δ, WeierstrassCurve.b₂,
    WeierstrassCurve.b₄, WeierstrassCurve.b₆,
    WeierstrassCurve.b₈, sourceA, sourceB]
  field_simp [h48, h864]
  ring

theorem short_target_discriminant {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (shortCurve (targetA t) (targetB t)).Δ =
      (t ^ 3 - 27) ^ 3 := by
  obtain ⟨_, h48, h864⟩ := small_denominators two three
  simp [shortCurve, WeierstrassCurve.Δ, WeierstrassCurve.b₂,
    WeierstrassCurve.b₄, WeierstrassCurve.b₆,
    WeierstrassCurve.b₈, targetA, targetB]
  field_simp [h48, h864]
  ring

theorem short_source_c4 {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (shortCurve (sourceA t) (sourceB t)).c₄ =
      t * (t ^ 3 - 24) := by
  obtain ⟨_, h48, _⟩ := small_denominators two three
  simp [shortCurve, WeierstrassCurve.c₄,
    WeierstrassCurve.b₂, WeierstrassCurve.b₄, sourceA]
  field_simp [h48]
  ring

theorem short_target_c4 {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (shortCurve (targetA t) (targetB t)).c₄ =
      t * (t ^ 3 + 216) := by
  obtain ⟨_, h48, _⟩ := small_denominators two three
  simp [shortCurve, WeierstrassCurve.c₄,
    WeierstrassCurve.b₂, WeierstrassCurve.b₄, targetA]
  field_simp [h48]
  ring

theorem short_source_is_elliptic {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (discriminant : t ^ 3 - 27 ≠ 0) :
    (shortCurve (sourceA t) (sourceB t)).IsElliptic := by
  constructor
  rw [short_source_discriminant t two three]
  exact isUnit_iff_ne_zero.mpr discriminant

theorem short_target_is_elliptic {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (discriminant : t ^ 3 - 27 ≠ 0) :
    (shortCurve (targetA t) (targetB t)).IsElliptic := by
  constructor
  rw [short_target_discriminant t two three]
  exact isUnit_iff_ne_zero.mpr (pow_ne_zero 3 discriminant)

theorem marked_not_vertical {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) :
    markedY (F := F) ≠
      (shortCurve (sourceA t) (sourceB t)).negY
        (markedX t) (markedY (F := F)) := by
  simp [shortCurve, WeierstrassCurve.Affine.negY, markedY]
  field_simp [two]
  intro equal
  apply two
  linear_combination equal

theorem marked_nonsingular {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (shortCurve (sourceA t) (sourceB t)).Nonsingular
      (markedX t) (markedY (F := F)) := by
  rw [WeierstrassCurve.Affine.nonsingular_iff]
  exact ⟨marked_point_equation t two three,
    Or.inr (marked_not_vertical t two)⟩

noncomputable def markedPoint {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (shortCurve (sourceA t) (sourceB t)).Point :=
  .some (markedX t) (markedY (F := F))
    (marked_nonsingular t two three)

theorem marked_slope {F : Type*} [Field F] [DecidableEq F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (shortCurve (sourceA t) (sourceB t)).slope
      (markedX t) (markedX t) (markedY (F := F))
      (markedY (F := F)) = t / 2 := by
  rw [WeierstrassCurve.Affine.slope_of_Y_ne rfl
    (marked_not_vertical t two)]
  obtain ⟨h12, h48, _⟩ := small_denominators two three
  simp [shortCurve, sourceA, markedX, markedY,
    WeierstrassCurve.Affine.negY]
  field_simp [two, h12, h48]
  ring_nf
  calc
    t * 2⁻¹ * 13824 = t * (2⁻¹ * 2) * 6912 := by ring
    _ = t * 6912 := by simp [two]

theorem marked_double_x {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (shortCurve (sourceA t) (sourceB t)).addX
      (markedX t) (markedX t) (t / 2) = markedX t := by
  obtain ⟨h12, _, _⟩ := small_denominators two three
  simp [WeierstrassCurve.Affine.addX, shortCurve, markedX]
  field_simp [two, h12]
  ring

theorem marked_double_y {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (shortCurve (sourceA t) (sourceB t)).addY
      (markedX t) (markedX t) (markedY (F := F))
      (t / 2) =
    (shortCurve (sourceA t) (sourceB t)).negY
      (markedX t) (markedY (F := F)) := by
  simp [WeierstrassCurve.Affine.addY,
    WeierstrassCurve.Affine.negAddY,
    WeierstrassCurve.Affine.addX, shortCurve]
  have hx : (t / 2) ^ 2 - markedX t - markedX t = markedX t := by
    simpa [WeierstrassCurve.Affine.addX, shortCurve] using
      (marked_double_x t two three)
  rw [hx]
  simp

theorem marked_point_double {F : Type*} [Field F] [DecidableEq F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    markedPoint t two three + markedPoint t two three =
      -markedPoint t two three := by
  unfold markedPoint
  rw [WeierstrassCurve.Affine.Point.add_self_of_Y_ne
    (marked_not_vertical t two)]
  simp only [marked_slope t two three,
    marked_double_x t two three, marked_double_y t two three]
  rfl

theorem marked_point_order_three {F : Type*} [Field F] [DecidableEq F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    addOrderOf (markedPoint t two three) = 3 := by
  have killed : 3 • markedPoint t two three = 0 := by
    rw [show (3 : ℕ) = 2 + 1 by decide, add_nsmul, one_nsmul,
      two_nsmul, marked_point_double t two three, neg_add_cancel]
  letI : Fact (Nat.Prime 3) := ⟨by norm_num⟩
  exact addOrderOf_eq_prime killed
    (WeierstrassCurve.Affine.Point.some_ne_zero
      (marked_nonsingular t two three))

noncomputable def shortSourceJ {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (discriminant : t ^ 3 - 27 ≠ 0) : F := by
  letI := short_source_is_elliptic t two three discriminant
  exact (shortCurve (sourceA t) (sourceB t)).j

noncomputable def shortTargetJ {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (discriminant : t ^ 3 - 27 ≠ 0) : F := by
  letI := short_target_is_elliptic t two three discriminant
  exact (shortCurve (targetA t) (targetB t)).j

theorem short_source_j {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (discriminant : t ^ 3 - 27 ≠ 0) :
    shortSourceJ t two three discriminant =
      t ^ 3 * (t ^ 3 - 24) ^ 3 / (t ^ 3 - 27) := by
  unfold shortSourceJ
  rw [WeierstrassCurve.j_eq,
    short_source_c4 t two three,
    short_source_discriminant t two three]
  rw [inv_mul_eq_div, mul_pow]

theorem short_target_j {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (discriminant : t ^ 3 - 27 ≠ 0) :
    shortTargetJ t two three discriminant =
      t ^ 3 * (t ^ 3 + 216) ^ 3 / (t ^ 3 - 27) ^ 3 := by
  unfold shortTargetJ
  rw [WeierstrassCurve.j_eq,
    short_target_c4 t two three,
    short_target_discriminant t two three]
  rw [inv_mul_eq_div, mul_pow]

theorem short_source_j_eq_sourceJ {F : Type*} [Field F]
    (t h : F) (cube : t ^ 3 = h + 27)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (nonzero : h ≠ 0) :
    shortSourceJ t two three (by rw [cube]; simpa using nonzero) =
      sourceJ h := by
  rw [short_source_j]
  unfold sourceJ
  rw [cube]
  have q : h + 27 - 24 = h + 3 := by ring
  have d : h + 27 - 27 = h := by ring
  rw [q, d]

theorem short_target_j_eq_quotientJ {F : Type*} [Field F]
    (t h : F) (cube : t ^ 3 = h + 27)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (nonzero : h ≠ 0) :
    shortTargetJ t two three (by rw [cube]; simpa using nonzero) =
      quotientJ h := by
  rw [short_target_j]
  unfold quotientJ
  rw [cube]
  have q : h + 27 + 216 = h + 243 := by ring
  have d : h + 27 - 27 = h := by ring
  rw [q, d]

end Cryptopals.SEAThreeShortVelu
