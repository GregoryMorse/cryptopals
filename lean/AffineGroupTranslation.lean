module

public import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.Point.VariableChange

set_option autoImplicit false

/-! Translating the abscissa of an affine Weierstrass model gives an additive
equivalence, with exact formulas for the finite points and infinity. -/
public section

namespace Cryptopals.AffineGroupTranslation

open WeierstrassCurve

variable {K : Type*} [Field K]

def translation (shift : K) : VariableChange K :=
  ⟨1, -shift, 0, 0⟩

def translate [DecidableEq K] (curve : WeierstrassCurve K) (shift : K) :
    curve.toAffine.Point ≃+ ((translation shift) • curve).toAffine.Point :=
  (Affine.Point.addEquivVariableChange curve (translation shift)).symm

def coordinates {W : Affine K} (point : W.Point) : Option (K × K) :=
  match point with
  | .zero => none
  | .some x y _ => some (x, y)

theorem discriminant (curve : WeierstrassCurve K) (shift : K) :
    ((translation shift) • curve).Δ = curve.Δ := by
  rw [variableChange_Δ]
  simp [translation]

theorem translated_coordinates [DecidableEq K] (curve : WeierstrassCurve K) (shift : K)
    (point : curve.toAffine.Point) :
    coordinates (translate curve shift point) =
      (coordinates point).map (fun pair => (pair.1 + shift, pair.2)) := by
  rw [translate, Affine.Point.coe_addEquivVariableChange_symm]
  cases point with
  | zero =>
    rw [← Affine.Point.zero_def, Affine.Point.equivVariableChange_symm_zero]
    rfl
  | some x y nonsingular =>
    rw [Affine.Point.equivVariableChange_symm_some]
    simp [coordinates, translation, VariableChange.inv_def]

theorem translated_nsmul_coordinates [DecidableEq K] (curve : WeierstrassCurve K) (shift : K)
    (point : curve.toAffine.Point) (scalar : Nat) :
    coordinates (scalar • translate curve shift point) =
      (coordinates (scalar • point)).map (fun pair => (pair.1 + shift, pair.2)) := by
  rw [← map_nsmul (translate curve shift) scalar point, translated_coordinates]

theorem translated_zsmul_coordinates [DecidableEq K] (curve : WeierstrassCurve K) (shift : K)
    (point : curve.toAffine.Point) (scalar : Int) :
    coordinates (scalar • translate curve shift point) =
      (coordinates (scalar • point)).map (fun pair => (pair.1 + shift, pair.2)) := by
  rw [← map_zsmul (translate curve shift) scalar point, translated_coordinates]

end Cryptopals.AffineGroupTranslation
