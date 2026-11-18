import QuadraticTwistProjective
import AffineGroupTranslation

set_option autoImplicit false
set_option Elab.async false

/-! The translated short model has the same point group as the unshifted
scaled Montgomery model. The translation fixes infinity and the ordinate. -/
namespace Cryptopals.MontgomeryShortGroup

open MontgomeryLadder (curve rhs)
open QuadraticTwistCount (shortCurve)
open QuadraticTwistLadder (shortA shortB)
open QuadraticTwistProjective (groupU)
open AffineGroupTranslation (translation translate coordinates)
open WeierstrassCurve

variable {K : Type*} [Field K]

def scaledMontgomery (c d : K) : Affine K :=
  ⟨0, 3 * c * d, 0, d ^ 2, 0⟩

abbrev shortModel (c d : K) : Affine K :=
  shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)

theorem base_model (c : K) : scaledMontgomery c 1 = curve (3 * c) := by
  simp [scaledMontgomery, curve]

theorem base_model_of_coefficient (a : K) (three : (3 : K) ≠ 0) :
    scaledMontgomery (a / 3) 1 = curve a := by
  rw [base_model, mul_comm, div_mul_cancel₀ _ three]

theorem scaled_equation (c d u v : K) (scaleNonzero : d ≠ 0) :
    (scaledMontgomery c d).Equation (d * u) (d * v) ↔ v ^ 2 = d * rhs (3 * c) u := by
  rw [Affine.equation_iff]
  simp only [scaledMontgomery, zero_mul, add_zero]
  have left : (d * v) ^ 2 = d ^ 2 * v ^ 2 := by ring
  have right : (d * u) ^ 3 + 3 * c * d * (d * u) ^ 2 + d ^ 2 * (d * u) =
      d ^ 2 * (d * rhs (3 * c) u) := by
    unfold rhs
    ring
  rw [left, right]
  exact ⟨mul_left_cancel₀ (pow_ne_zero _ scaleNonzero), congrArg (d ^ 2 * ·)⟩

theorem translated_model (c d : K) :
    ((translation (d * c)) • scaledMontgomery c d).toAffine = shortModel c d := by
  ext
  all_goals
    simp [translation, scaledMontgomery, shortModel, shortCurve, shortA, shortB,
      variableChange_a₁, variableChange_a₂, variableChange_a₃, variableChange_a₄, variableChange_a₆]
    <;> ring

theorem discriminant_preserved (c d : K) :
    (shortModel c d).Δ = (scaledMontgomery c d).Δ := by
  rw [← translated_model c d]
  exact AffineGroupTranslation.discriminant (scaledMontgomery c d) (d * c)

def toShort [DecidableEq K] (c d : K) : (scaledMontgomery c d).Point ≃+ (shortModel c d).Point :=
  (translate (scaledMontgomery c d) (d * c)).trans
    (AddEquiv.cast (M := fun W : Affine K => W.Point) (translated_model c d))

private theorem coordinates_cast [DecidableEq K] {W V : Affine K} (same : W = V) (point : W.Point) :
    coordinates ((AddEquiv.cast (M := fun C : Affine K => C.Point) same) point) = coordinates point := by
  subst V
  rfl

theorem translated_coordinates [DecidableEq K] (c d : K) (point : (scaledMontgomery c d).Point) :
    coordinates (toShort c d point) =
      (coordinates point).map (fun pair => (pair.1 + d * c, pair.2)) := by
  rw [toShort, AddEquiv.trans_apply, coordinates_cast]
  exact AffineGroupTranslation.translated_coordinates (scaledMontgomery c d) (d * c) point

theorem point_cardinality [DecidableEq K] (c d : K) :
    Nat.card (scaledMontgomery c d).Point = Nat.card (shortModel c d).Point :=
  Nat.card_congr (toShort c d).toEquiv

private theorem group_u_coordinates (c d : K) (point : (shortModel c d).Point) :
    groupU c d point = (coordinates point).map (fun pair => pair.1 / d - c) := by
  cases point <;> rfl

theorem decoded_u [DecidableEq K] (c d : K) (scaleNonzero : d ≠ 0)
    (point : (scaledMontgomery c d).Point) :
    groupU c d (toShort c d point) = (coordinates point).map (fun pair => pair.1 / d) := by
  rw [group_u_coordinates, translated_coordinates]
  cases coordinates point with
  | none => rfl
  | some pair =>
    simp only [Option.map_some, Option.some.injEq]
    field_simp [scaleNonzero]
    ring

theorem decoded_scalar_u [DecidableEq K] (c d : K) (scaleNonzero : d ≠ 0)
    (point : (scaledMontgomery c d).Point) (scalar : Nat) :
    groupU c d (scalar • toShort c d point) =
      (coordinates (scalar • point)).map (fun pair => pair.1 / d) := by
  rw [← map_nsmul (toShort c d) scalar point, decoded_u c d scaleNonzero]

end Cryptopals.MontgomeryShortGroup
