import SEAThreeTateShortChange
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.BaseChange
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.Point.VariableChange

set_option autoImplicit false

/-! The native-field point isomorphism and the function-field point
isomorphism used by Vélu's kernel theorem agree after trivial base change. -/
namespace Cryptopals.SEAThreeChangePoint

open WeierstrassCurve.Affine
open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeTateShortChange
open Cryptopals.SEAThreeShortVelu

private theorem affine_point_cast_some
    {F : Type*} [Field F]
    {A B : WeierstrassCurve.Affine F}
    (equal : A = B) (x y : F)
    (nonsingular : A.Nonsingular x y) :
    equal ▸ (Point.some x y nonsingular) =
      Point.some x y (equal ▸ nonsingular) := by
  cases equal
  rfl

private theorem base_change_point_cast
    {F : Type*} [Field F] [DecidableEq F]
    {A B : WeierstrassCurve.Affine F}
    (equal : A = B) (P : A.Point) :
    (congrArg (fun W : WeierstrassCurve.Affine F =>
      (W⁄F).toAffine.Point) equal) ▸
        (Point.equivBaseChangeSelf A P) =
      Point.equivBaseChangeSelf B (equal ▸ P) := by
  cases equal
  rfl

theorem point_change_commutes_self_base_change
    {F : Type*} [Field F] [DecidableEq F]
    (E : WeierstrassCurve F)
    (C : WeierstrassCurve.VariableChange F)
    (Q : (C • E).toAffine.Point) :
    E.pointEquivVariableChange F C
      (Point.equivBaseChangeSelf (C • E).toAffine Q) =
    Point.equivBaseChangeSelf E.toAffine
      ((Point.addEquivVariableChange E C) Q) := by
  cases Q with
  | zero =>
      change E.pointEquivVariableChange F C
        (Point.equivBaseChangeSelf (C • E).toAffine 0) =
        Point.equivBaseChangeSelf E.toAffine
          ((Point.addEquivVariableChange E C) 0)
      simp
  | some x y h =>
      simp only [Point.equivBaseChangeSelf_some,
        WeierstrassCurve.pointEquivVariableChange_some,
        Point.coe_addEquivVariableChange,
        Point.equivVariableChange_some]
      rfl

theorem tate_origin_changes_to_marked
    {F : Type*} [Field F] [DecidableEq F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    ((tateCurve t).pointEquivVariableChange F (toShortChange t)).symm
      (Point.equivBaseChangeSelf (tateCurve t).toAffine (tateOrigin t)) =
    Point.equivBaseChangeSelf ((toShortChange t) • (tateCurve t)).toAffine
      (changedMarkedPoint t two three) := by
  let equiv := (tateCurve t).pointEquivVariableChange F (toShortChange t)
  apply equiv.injective
  rw [AddEquiv.apply_symm_apply]
  rw [point_change_commutes_self_base_change]
  exact (congrArg
    (Point.equivBaseChangeSelf (tateCurve t).toAffine)
    (changed_marked_maps_to_origin t two three)).symm

theorem changed_marked_cast_to_short
    {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (tate_to_short t two three) ▸ changedMarkedPoint t two three =
      markedPoint t two three := by
  simpa only [changedMarkedPoint, markedPoint] using
    (affine_point_cast_some (tate_to_short t two three)
      (markedX t) (markedY (F := F))
      ((tate_to_short t two three).symm ▸
        marked_nonsingular t two three))

theorem tate_origin_changes_to_short_marked
    {F : Type*} [Field F] [DecidableEq F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    let hcurve := tate_to_short t two three
    (congrArg (fun W : WeierstrassCurve.Affine F =>
      (W⁄F).toAffine.Point) hcurve) ▸
      (((tateCurve t).pointEquivVariableChange F (toShortChange t)).symm
        (Point.equivBaseChangeSelf (tateCurve t).toAffine (tateOrigin t))) =
    Point.equivBaseChangeSelf
      (Cryptopals.QuadraticTwistCount.shortCurve
        (sourceA t) (sourceB t)) (markedPoint t two three) := by
  dsimp only
  rw [tate_origin_changes_to_marked t two three]
  rw [base_change_point_cast (tate_to_short t two three)
    (changedMarkedPoint t two three)]
  rw [changed_marked_cast_to_short t two three]

end Cryptopals.SEAThreeChangePoint
