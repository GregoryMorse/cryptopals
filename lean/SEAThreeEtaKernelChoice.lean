import SEAThreeGenericAutomorphism
import SEAThreeTateScale
import SEAThreePointComposition

set_option autoImplicit false

/-! Choice independence for the generic level-three eta kernel. -/
namespace Cryptopals.SEAThreeEtaKernelChoice

open Cryptopals.SEAThreeGenericAutomorphism
open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeTateScale
open Cryptopals.SEAThreePointComposition
open WeierstrassCurve.Affine

noncomputable def sourceOrigin
    {F : Type*} [Field F] [DecidableEq F]
    (E : WeierstrassCurve F) (t : F)
    (C : WeierstrassCurve.VariableChange F)
    (model : C • tateCurve t = E) : E.toAffine.Point :=
  let inverseModel : C⁻¹ • E = tateCurve t := by
    rw [← model, inv_smul_smul]
  Point.addEquivVariableChange E C⁻¹
    ((congrArg (fun W : WeierstrassCurve F => W.toAffine.Point)
      inverseModel.symm) ▸ tateOrigin t)

private theorem order_transport
    {F : Type*} [Field F] [DecidableEq F]
    {V V' : WeierstrassCurve F} (equal : V = V')
    (P : V.toAffine.Point) :
    addOrderOf ((congrArg (fun W : WeierstrassCurve F =>
      W.toAffine.Point) equal) ▸ P) = addOrderOf P := by
  cases equal
  rfl

theorem sourceOrigin_order_three
    {F : Type*} [Field F] [DecidableEq F]
    (E : WeierstrassCurve F) (t : F)
    (C : WeierstrassCurve.VariableChange F)
    (model : C • tateCurve t = E) :
    addOrderOf (sourceOrigin E t C model) = 3 := by
  unfold sourceOrigin
  let inverseModel : C⁻¹ • E = tateCurve t := by
    rw [← model, inv_smul_smul]
  dsimp only
  let changed : (C⁻¹ • E).toAffine.Point :=
    ((congrArg (fun W : WeierstrassCurve F => W.toAffine.Point)
      inverseModel.symm) ▸ tateOrigin t)
  calc
    addOrderOf (Point.addEquivVariableChange E C⁻¹ changed) =
        addOrderOf changed :=
      (Point.addEquivVariableChange E C⁻¹).addOrderOf_eq changed
    _ = addOrderOf (tateOrigin t) :=
      order_transport inverseModel.symm (tateOrigin t)
    _ = 3 := tate_origin_order_three t

theorem sourceOrigin_xRep
    {F : Type*} [Field F] [DecidableEq F]
    (E : WeierstrassCurve F) (t : F)
    (C : WeierstrassCurve.VariableChange F)
    (model : C • tateCurve t = E) :
    (sourceOrigin E t C model).xRep = ![(C⁻¹).r, 1] := by
  unfold sourceOrigin
  let inverseModel : C⁻¹ • E = tateCurve t := by
    rw [← model, inv_smul_smul]
  have castOrigin :
      ((congrArg (fun W : WeierstrassCurve F => W.toAffine.Point)
        inverseModel.symm) ▸ tateOrigin t) =
      Point.some 0 0 (inverseModel.symm ▸ tate_origin_nonsingular t) := by
    simpa only [tateOrigin] using
      (transport_some inverseModel.symm 0 0
        (tate_origin_nonsingular t))
  dsimp only
  rw [castOrigin]
  simp [Point.coe_addEquivVariableChange,
    Point.equivVariableChange_some]

theorem scale_comp_inverse_translation
    {F : Type*} [Field F]
    (C : WeierstrassCurve.VariableChange F) (u : Fˣ) :
    ((C * scaleChange u)⁻¹).r = (C⁻¹).r := by
  simp [WeierstrassCurve.VariableChange.mul_def,
    WeierstrassCurve.VariableChange.inv_def, scaleChange]
  field_simp [Units.ne_zero u, Units.ne_zero C.u]

theorem same_model_inverse_translation
    {F : Type*} [Field F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (T : WeierstrassCurve F)
    (C₁ C₂ : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (first : C₁ • T = shortModel A B)
    (second : C₂ • T = shortModel A B) :
    (C₁⁻¹).r = (C₂⁻¹).r := by
  have secondInv : C₂⁻¹ • shortModel A B = T := by
    rw [← second, inv_smul_smul]
  have fixed : (C₁ * C₂⁻¹) • shortModel A B =
      shortModel A B := by
    rw [mul_smul, secondInv, first]
  obtain ⟨hr, _, _, sign⟩ :=
    short_fixed_parameters A B (C₁ * C₂⁻¹) two three
      (short_generic_coefficients A B notZero not1728).1
      (short_generic_coefficients A B notZero not1728).2 fixed
  have hr' : C₁.r * (((C₂.u : F) ^ 2)⁻¹) -
      C₂.r * (((C₂.u : F) ^ 2)⁻¹) = 0 := by
    simpa [WeierstrassCurve.VariableChange.mul_def,
      WeierstrassCurve.VariableChange.inv_def, sub_eq_add_neg] using hr
  have unitSq : (((C₂.u : F) ^ 2)⁻¹) ≠ 0 :=
    inv_ne_zero (pow_ne_zero _ (Units.ne_zero _))
  have sameR : C₁.r = C₂.r := by
    have diff : (C₁.r - C₂.r) *
        (((C₂.u : F) ^ 2)⁻¹) = 0 := by
      linear_combination hr'
    exact sub_eq_zero.mp ((mul_eq_zero.mp diff).resolve_right unitSq)
  have sameU : (C₁.u⁻¹ : Fˣ) ^ 2 = (C₂.u⁻¹ : Fˣ) ^ 2 := by
    rcases sign with positive | negative
    · have product : C₁.u * C₂.u⁻¹ = 1 := by
        simpa [WeierstrassCurve.VariableChange.mul_def,
          WeierstrassCurve.VariableChange.inv_def] using positive
      have unitEqual : C₁.u = C₂.u := by
        calc
          C₁.u = (C₁.u * C₂.u⁻¹) * C₂.u := by group
          _ = C₂.u := by rw [product]; simp
      rw [unitEqual]
    · have product : C₁.u * C₂.u⁻¹ = -1 := by
        simpa [WeierstrassCurve.VariableChange.mul_def,
          WeierstrassCurve.VariableChange.inv_def] using negative
      have unitEqual : C₁.u = -C₂.u := by
        calc
          C₁.u = (C₁.u * C₂.u⁻¹) * C₂.u := by group
          _ = -C₂.u := by rw [product]; simp
      simp [unitEqual]
  have sameUVal : (((C₁.u⁻¹ : Fˣ) : F) ^ 2) =
      (((C₂.u⁻¹ : Fˣ) : F) ^ 2) :=
    congrArg (fun u : Fˣ => (u : F)) sameU
  change -C₁.r * (((C₁.u⁻¹ : Fˣ) : F) ^ 2) =
    -C₂.r * (((C₂.u⁻¹ : Fˣ) : F) ^ 2)
  rw [sameR, sameUVal]

/-- For a fixed generic short source and fixed eta parameter, every
Tate normalization sends its marked origin to the same source
x-coordinate. -/
theorem same_eta_inverse_translation
    {F : Type*} [Field F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (t t' : F) (nonzero : t ≠ 0)
    (sameCube : t ^ 3 = t' ^ 3)
    (C₁ C₂ : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (first : C₁ • tateCurve t = shortModel A B)
    (second : C₂ • tateCurve t' = shortModel A B) :
    (C₁⁻¹).r = (C₂⁻¹).r := by
  obtain ⟨u, cube, scale⟩ :=
    tate_equal_cube_unit t t' nonzero sameCube
  have secondSame : (C₂ * scaleChange u) • tateCurve t =
      shortModel A B := by
    rw [mul_smul, tate_scale t t' u cube scale, second]
  have translation :=
    same_model_inverse_translation A B (tateCurve t)
      C₁ (C₂ * scaleChange u) two three notZero not1728
      first secondSame
  simpa only [scale_comp_inverse_translation] using translation

/-- A generic eta parameter determines one cyclic order-three source
line independently of both the cube-root Tate parameter and the
admissible coordinate change used to place its Tate model on the
source. -/
theorem same_eta_source_line
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (t t' : F) (nonzero : t ≠ 0)
    (sameCube : t ^ 3 = t' ^ 3)
    (C₁ C₂ : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (first : C₁ • tateCurve t = shortModel A B)
    (second : C₂ • tateCurve t' = shortModel A B) :
    AddSubgroup.zmultiples
      (sourceOrigin (shortModel A B) t C₁ first) =
    AddSubgroup.zmultiples
      (sourceOrigin (shortModel A B) t' C₂ second) := by
  have sameTranslation :=
    same_eta_inverse_translation A B t t' nonzero sameCube
      C₁ C₂ two three notZero not1728 first second
  have sameX :
      (sourceOrigin (shortModel A B) t C₁ first).xRep =
      (sourceOrigin (shortModel A B) t' C₂ second).xRep := by
    rw [sourceOrigin_xRep, sourceOrigin_xRep, sameTranslation]
  rcases Point.eq_or_eq_neg_of_xRep_eq_xRep sameX with same | opposite
  · rw [same]
  · rw [opposite]
    exact zmultiples_neg_eq _

end Cryptopals.SEAThreeEtaKernelChoice
