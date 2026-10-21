import SEAThreeShortVelu

import Mathlib.AlgebraicGeometry.EllipticCurve.VariableChange
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.Point.VariableChange

set_option autoImplicit false

/-! The explicit admissible coordinate change from the marked Tate curve
to the short model on which the normalized Vélu target was identified. -/
namespace Cryptopals.SEAThreeTateShortChange

open Cryptopals.QuadraticTwistCount
open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeShortVelu

def toShortChange {F : Type*} [Field F] (t : F) :
    WeierstrassCurve.VariableChange F :=
  ⟨1, -(t ^ 2 / 12), -(t / 2), (t ^ 3 - 12) / 24⟩

theorem tate_to_short {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    ((toShortChange t) • (tateCurve t)).toAffine =
      shortCurve (sourceA t) (sourceB t) := by
  obtain ⟨h12, h48, h864⟩ := small_denominators two three
  have h24 : (24 : F) ≠ 0 := by
    have h : (24 : F) = 2 ^ 3 * 3 := by norm_num
    rw [h]
    exact mul_ne_zero (pow_ne_zero _ two) three
  ext
  all_goals
    simp [toShortChange, tateCurve, shortCurve, sourceA, sourceB,
      WeierstrassCurve.variableChange_a₁,
      WeierstrassCurve.variableChange_a₂,
      WeierstrassCurve.variableChange_a₃,
      WeierstrassCurve.variableChange_a₄,
      WeierstrassCurve.variableChange_a₆]
    field_simp [two, three, h12, h24, h48, h864]
    ring

theorem tate_target_to_short {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    ((toShortChange t) • (tateQuotientCandidate t)).toAffine =
      shortCurve (targetA t) (targetB t) := by
  obtain ⟨h12, h48, h864⟩ := small_denominators two three
  have h24 : (24 : F) ≠ 0 := by
    have h : (24 : F) = 2 ^ 3 * 3 := by norm_num
    rw [h]
    exact mul_ne_zero (pow_ne_zero _ two) three
  ext
  all_goals
    simp [toShortChange, tateQuotientCandidate, shortCurve, targetA, targetB,
      WeierstrassCurve.variableChange_a₁,
      WeierstrassCurve.variableChange_a₂,
      WeierstrassCurve.variableChange_a₃,
      WeierstrassCurve.variableChange_a₄,
      WeierstrassCurve.variableChange_a₆]
    field_simp [two, three, h12, h24, h48, h864]
    ring

theorem tate_affine_to_short {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (toShortChange t) • (tateCurve t).toAffine =
      shortCurve (sourceA t) (sourceB t) := by
  exact tate_to_short t two three

theorem tate_target_affine_to_short {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (toShortChange t) • (tateQuotientCandidate t).toAffine =
      shortCurve (targetA t) (targetB t) := by
  exact tate_target_to_short t two three

noncomputable def changedMarkedPoint {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    ((toShortChange t) • (tateCurve t)).toAffine.Point :=
  .some (markedX t) (markedY (F := F))
    ((tate_to_short t two three).symm ▸
      marked_nonsingular t two three)

theorem changed_marked_maps_to_origin {F : Type*} [Field F]
    [DecidableEq F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (WeierstrassCurve.Affine.Point.addEquivVariableChange
      (tateCurve t) (toShortChange t))
      (changedMarkedPoint t two three) = tateOrigin t := by
  unfold changedMarkedPoint tateOrigin
  rw [WeierstrassCurve.Affine.Point.coe_addEquivVariableChange]
  rw [WeierstrassCurve.Affine.Point.equivVariableChange_some]
  simp only [toShortChange, Units.val_one, one_pow, one_mul]
  simp only [WeierstrassCurve.Affine.Point.some.injEq]
  constructor
  · simp [markedX]
  · simp [markedX, markedY]
    obtain ⟨h12, _, _⟩ := small_denominators two three
    have h24 : (24 : F) ≠ 0 := by
      have h : (24 : F) = 2 ^ 3 * 3 := by norm_num
      rw [h]
      exact mul_ne_zero (pow_ne_zero _ two) three
    field_simp [two, h12, h24]
    ring

end Cryptopals.SEAThreeTateShortChange
