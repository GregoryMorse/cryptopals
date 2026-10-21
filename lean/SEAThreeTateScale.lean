import SEAThreeTateCurve
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.Point.VariableChange

set_option autoImplicit false

/-! Cube-root rescaling relates Tate models with the same level-three
eta parameter and preserves their marked origin. -/
namespace Cryptopals.SEAThreeTateScale

open Cryptopals.SEAThreeTateCurve

def scaleChange {F : Type*} [Field F] (u : Fˣ) :
    WeierstrassCurve.VariableChange F :=
  { u := u, r := 0, s := 0, t := 0 }

theorem tate_scale
    {F : Type*} [Field F]
    (t t' : F) (u : Fˣ)
    (cube : (((u⁻¹ : Fˣ) : F) ^ 3) = 1)
    (scale : t' = ((u⁻¹ : Fˣ) : F) * t) :
    scaleChange u • tateCurve t = tateCurve t' := by
  have cubeU : ((u : F) ^ 3) = 1 := by
    have unitCube : (u⁻¹ : Fˣ) ^ 3 = 1 := Units.ext cube
    have inverseCube := congrArg Inv.inv unitCube
    have unitCubeU : u ^ 3 = 1 := by
      simpa [inv_pow] using inverseCube
    exact congrArg (fun v : Fˣ => (v : F)) unitCubeU
  ext <;>
    simp [scaleChange, tateCurve, WeierstrassCurve.variableChange_a₁,
      WeierstrassCurve.variableChange_a₂,
      WeierstrassCurve.variableChange_a₃,
      WeierstrassCurve.variableChange_a₄,
      WeierstrassCurve.variableChange_a₆, cubeU, scale]

/-- Two nonzero Tate parameters with the same cube differ by a
unit cube-root rescaling. -/
theorem tate_equal_cube_unit
    {F : Type*} [Field F]
    (t t' : F) (nonzero : t ≠ 0)
    (sameCube : t ^ 3 = t' ^ 3) :
    ∃ u : Fˣ,
      (((u⁻¹ : Fˣ) : F) ^ 3 = 1) ∧
      t' = ((u⁻¹ : Fˣ) : F) * t := by
  have nonzero' : t' ≠ 0 := by
    intro zero'
    have zeroCube : t ^ 3 = 0 := by simpa [zero'] using sameCube
    exact (pow_ne_zero 3 nonzero) zeroCube
  have ratioNonzero : t' / t ≠ 0 := div_ne_zero nonzero' nonzero
  have ratioCube : (t' / t) ^ 3 = 1 := by
    rw [div_pow, ← sameCube]
    exact div_self (pow_ne_zero 3 nonzero)
  have ratioTimes : t' = (t' / t) * t := by
    field_simp
  let u : Fˣ := (Units.mk0 (t' / t) ratioNonzero)⁻¹
  refine ⟨u, ?_, ?_⟩
  · simpa [u] using ratioCube
  · simpa [u] using ratioTimes

theorem tate_equal_cube_change
    {F : Type*} [Field F]
    (t t' : F) (nonzero : t ≠ 0)
    (sameCube : t ^ 3 = t' ^ 3) :
    ∃ u : Fˣ,
      scaleChange u • tateCurve t = tateCurve t' := by
  obtain ⟨u, cube, scale⟩ :=
    tate_equal_cube_unit t t' nonzero sameCube
  exact ⟨u, tate_scale t t' u cube scale⟩

private theorem transport_some
    {F : Type*} [Field F]
    {V V' : WeierstrassCurve F} (equal : V = V')
    (x y : F) (nonsingular : V.toAffine.Nonsingular x y) :
    ((congrArg (fun W : WeierstrassCurve F => W.toAffine.Point)
      equal) ▸ (WeierstrassCurve.Affine.Point.some x y nonsingular)) =
      WeierstrassCurve.Affine.Point.some x y (equal ▸ nonsingular) := by
  cases equal
  rfl

/-- The rescaling is a pointed isomorphism: it takes the visible
order-three point on the second Tate model to that on the first. -/
theorem tate_scale_origin
    {F : Type*} [Field F] [DecidableEq F]
    (t t' : F) (u : Fˣ)
    (cube : (((u⁻¹ : Fˣ) : F) ^ 3) = 1)
    (scale : t' = ((u⁻¹ : Fˣ) : F) * t) :
    let equal := tate_scale t t' u cube scale
    WeierstrassCurve.Affine.Point.addEquivVariableChange
      (tateCurve t) (scaleChange u)
        ((congrArg (fun W : WeierstrassCurve F => W.toAffine.Point)
          equal.symm) ▸ tateOrigin t') =
      tateOrigin t := by
  let equal := tate_scale t t' u cube scale
  have castOrigin :
      ((congrArg (fun W : WeierstrassCurve F => W.toAffine.Point)
        equal.symm) ▸ tateOrigin t') =
        .some 0 0 (equal.symm ▸ tate_origin_nonsingular t') := by
    simpa only [tateOrigin] using
      (transport_some equal.symm 0 0
        (tate_origin_nonsingular t'))
  dsimp only
  rw [castOrigin]
  change WeierstrassCurve.Affine.Point.equivVariableChange
    (tateCurve t) (scaleChange u) (.some 0 0 _) =
      tateOrigin t
  rw [WeierstrassCurve.Affine.Point.equivVariableChange_some]
  simp [scaleChange, tateOrigin]

theorem tate_equal_cube_origin
    {F : Type*} [Field F] [DecidableEq F]
    (t t' : F) (nonzero : t ≠ 0)
    (sameCube : t ^ 3 = t' ^ 3) :
    ∃ u : Fˣ,
      ∃ cube : (((u⁻¹ : Fˣ) : F) ^ 3 = 1),
      ∃ scale : t' = ((u⁻¹ : Fˣ) : F) * t,
      let equal := tate_scale t t' u cube scale
      WeierstrassCurve.Affine.Point.addEquivVariableChange
        (tateCurve t) (scaleChange u)
          ((congrArg (fun W : WeierstrassCurve F => W.toAffine.Point)
            equal.symm) ▸ tateOrigin t') = tateOrigin t := by
  obtain ⟨u, cube, scale⟩ :=
    tate_equal_cube_unit t t' nonzero sameCube
  exact ⟨u, cube, scale, tate_scale_origin t t' u cube scale⟩

end Cryptopals.SEAThreeTateScale
